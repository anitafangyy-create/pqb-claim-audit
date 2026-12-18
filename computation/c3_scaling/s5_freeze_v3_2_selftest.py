#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3_2_selftest.py — R2.3c 冻结工具的正向演练与负向测试

覆盖审核方要求的全部 P0/P1 场景：序号 2 固定基准、路径逃逸、符号链接、
实际输入隔离、绑定白名单、锚定记录类型/末尾换行/并发、写入中断后的状态机、
生命周期路径与证据文件符号链接、异常统一转拒绝码。

运行：python3 s5_freeze_v3_2_selftest.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="s5fz31_")
CASES = []
TOOL = "s5_freeze_v3_2.py"


def fresh(tag):
    d = os.path.join(TMP, "root_" + tag)
    shutil.copytree(HERE, d, ignore=shutil.ignore_patterns(
        "_rehearsal_seq3", "__pycache__", ".s5_freeze_v3_2.lock"))
    return d


def run(root, *args, env=None):
    p = subprocess.run([sys.executable, os.path.join(root, TOOL), "--root", root, *args],
                       capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr


def _ts(offset_h=0.0):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(hours=offset_h)).strftime("%Y-%m-%dT%H:%M:%SZ")


def fabricate_frozen(root):
    """伪造已 FROZEN + approved 的 prereg，仅用于测试门槛分支。"""
    d = json.load(open(os.path.join(root, "results/s5_prereg_v3_draft.json"), encoding="utf-8"))
    d["status"] = "FROZEN"
    d["execution_approved"] = True
    d["frozen_at_utc"] = "2026-12-09T00:00:00Z"
    json.dump(d, open(os.path.join(root, "results/s5_prereg_v3.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)


def fabricate_evidence(root, **over):
    ev = {
        "reclaim_policy": "TEST-FIXTURE：任务结束 30 分钟后回收（占位）",
        "idle_suspend_policy": "TEST-FIXTURE：无空闲休眠（占位）",
        "max_runtime_policy": "TEST-FIXTURE：单容器 24 h（占位）",
        "lifecycle_policy_verified": True,
        "persistent_storage_path": "/mnt/persist/pqb_s5",
        "persistent_storage_verified": True,
        "checkpoint_restore_verified": True,
        "evidence_source": "TEST-FIXTURE（非真实证据）",
        "verified_by": "selftest",
        "verified_at_utc": _ts(),
    }
    ev.update(over)
    p = os.path.join(root, "results/s5_container_lifecycle_evidence.json")
    json.dump(ev, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    return p


def case(name, cond, detail=""):
    CASES.append((name, bool(cond), detail))
    print("%-52s %s %s" % (name, "PASS" if cond else "FAIL", detail))


def expect_refused(name, root, args, code, **kw):
    rc, out, err = run(root, *args, **kw)
    ok = rc == 3 and ("REFUSED %s" % code) in err
    case(name, ok, (err.strip() or out.strip())[:64])
    return rc, out, err


BASE = ["--allow-remote-unverified"]
sys.path.insert(0, HERE)
import s5_freeze_v3_2 as fz  # noqa: E402

# ---------------------------------------------------------------- 基本模式
r = fresh("t01")
rc, out, err = run(r, "--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json")
case("T01 check 只读不落盘", rc == 0 and not os.path.exists(
    os.path.join(r, "results/s5_freeze_manifest_v3.sha256")), "rc=%d" % rc)

r = fresh("t02")
rc, out, err = run(r, "--mode", "rehearsal", "--prereg", "results/s5_prereg_v3_draft.json", *BASE)
reh = os.path.join(r, "results/_rehearsal_seq3/s5_SEAL_v3_REHEARSAL.json")
case("T02 rehearsal 只写演练区", rc == 0 and os.path.exists(reh)
     and not os.path.exists(os.path.join(r, "results/s5_SEAL_v3.json")), "rc=%d" % rc)

expect_refused("T03 sequence=2 被拒", fresh("t03"),
               ["--mode", "check", "--sequence", "2", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_SEQUENCE")
expect_refused("T04 缺正式 prereg 被拒", fresh("t04"), ["--mode", "freeze"] + BASE,
               "REFUSED_MISSING_INPUT")

# ---------------------------------------------------------------- P0-2 路径安全
r = fresh("t05")
open(os.path.join(TMP, "outside_prereg.json"), "w", encoding="utf-8").write('{"status":"FROZEN"}')
expect_refused("T05 --prereg 用 ../ 逃逸被拒", r,
               ["--mode", "check", "--prereg", "../outside_prereg.json"], "REFUSED_PATH_ESCAPE")
expect_refused("T06 --prereg 用绝对路径被拒", r,
               ["--mode", "check", "--prereg", os.path.join(TMP, "outside_prereg.json")],
               "REFUSED_PATH_ABSOLUTE")

r = fresh("t07")
outside_dir = os.path.join(TMP, "outside_dir")
os.makedirs(outside_dir, exist_ok=True)
open(os.path.join(outside_dir, "p.json"), "w", encoding="utf-8").write('{"status":"FROZEN"}')
os.symlink(os.path.join(outside_dir, "p.json"), os.path.join(r, "results/evil.json"))
expect_refused("T07 输入为越界符号链接被拒", r,
               ["--mode", "check", "--prereg", "results/evil.json"], "REFUSED_PATH_ESCAPE")

r = fresh("t08")
os.symlink(os.path.join(r, "results/s5_SEAL.json"), os.path.join(r, "results/alias_seal.json"))
expect_refused("T08 序号2冻结件别名被隔离检查拦下", r,
               ["--mode", "check", "--prereg", "results/alias_seal.json"], "REFUSED_INPUT_IS_SEQ2")

# ---------------------------------------------------------------- P0-1 序号2 基准
r = fresh("t09")
mp = os.path.join(r, "results/s5_freeze_manifest.sha256")
lines = open(mp, encoding="utf-8").read().rstrip("\n").split("\n")
open(mp, "w", encoding="utf-8").write(lines[0] + "\n")
expect_refused("T09 序号2 manifest 被截断为1条被拒", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_SEQ2_MANIFEST_HASH")

# 单元级：伪造 manifest 哈希与基准一致后，内容层检查仍然生效
r = fresh("t10")
mp = os.path.join(r, "results/s5_freeze_manifest.sha256")
with open(mp, "w", encoding="utf-8") as fh:
    fh.write("%s  s5_budget.cu\n" % fz.SEQ2_EXPECTED["s5_budget.cu"])
fz.SEQ2_MANIFEST_SHA256 = fz.sha256_file(mp)
try:
    fz.verify_seq2_chain(os.path.realpath(r))
    ok, detail = False, "未拒绝"
except fz.Refused as e:
    ok, detail = e.code in ("REFUSED_SEQ2_ENTRY_COUNT", "REFUSED_SEQ2_MANIFEST_CONTENT"), e.code
case("T10 单条 manifest 即使哈希对齐也被内容校验拒", ok, detail)
fz.SEQ2_MANIFEST_SHA256 = "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76"

r = fresh("t11")
mp = os.path.join(r, "results/s5_freeze_manifest.sha256")
ln = open(mp, encoding="utf-8").read().rstrip("\n").split("\n")
open(mp, "w", encoding="utf-8").write("\n".join(ln + [ln[0]]) + "\n")
fz2_ok = False
try:
    fz.verify_seq2_chain(os.path.realpath(r))
except fz.Refused as e:
    fz2_ok = e.code == "REFUSED_SEQ2_MANIFEST_HASH"
case("T11 manifest 追加重复条目被拒（哈希先行）", fz2_ok, "REFUSED_SEQ2_MANIFEST_HASH")

r = fresh("t12")
sp = os.path.join(r, "results/s5_SEAL.json")
d = json.load(open(sp, encoding="utf-8"))
d["frozen_at_utc"] = "2026-12-07T06:04:50+00:00"
json.dump(d, open(sp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T12 序号2 SEAL 被替换被拒", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_SEQ2_SEAL_HASH")

# ---------------------------------------------------------------- P0-4 绑定
r = fresh("t13")
_pp = json.load(open(os.path.join(r, "results/s5_prereg_v3_draft.json"), encoding="utf-8"))
_orig_files = dict(fz.BINDING_FILES)
fz.BINDING_FILES = dict(_orig_files, **{"ghost_source.py": "ghost_source.py"})
_pp["code_binding_r2_2_1"]["ghost_source.py"] = "a" * 64
try:
    fz.check_bindings(os.path.realpath(r), _pp, True)
    t13_ok, t13_detail = False, "未拒绝"
except fz.Refused as e:
    t13_ok = e.code == "REFUSED_BINDING_MISMATCH" and "不存在" in e.msg
    t13_detail = e.code
fz.BINDING_FILES = _orig_files
case("T13 绑定文件缺失被拒（不再静默跳过）", t13_ok, t13_detail)

r = fresh("t14")
pp = os.path.join(r, "results/s5_prereg_v3_draft.json")
d = json.load(open(pp, encoding="utf-8"))
d["code_binding_r2_2_1"]["extra_field"] = "a" * 64
json.dump(d, open(pp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T14 绑定块含未声明键被拒", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_BINDING_UNKNOWN_KEY")

r = fresh("t15")
pp = os.path.join(r, "results/s5_prereg_v3_draft.json")
d = json.load(open(pp, encoding="utf-8"))
d["code_binding_r2_2_1"]["s5_analyze_v2r2_1.py"] = "A" * 64
json.dump(d, open(pp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T15 绑定哈希非小写十六进制被拒", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_BINDING_MISMATCH")

# ---------------------------------------------------------------- P0-5 生命周期
r = fresh("t16")
fabricate_frozen(r)
expect_refused("T16 缺生命周期证据被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

r = fresh("t17")
fabricate_frozen(r)
fabricate_evidence(r, persistent_storage_path="/workspace/out")
expect_refused("T17 持久化路径在 /workspace 被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

r = fresh("t18")
fabricate_frozen(r)
os.symlink("/workspace", os.path.join(r, "results/ws_link"))
fabricate_evidence(r, persistent_storage_path=os.path.join(r, "results/ws_link", "out"))
os.makedirs("/workspace", exist_ok=True) if False else None
expect_refused("T18 符号链接指向 /workspace 被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

r = fresh("t19")
fabricate_frozen(r)
fabricate_evidence(r, lifecycle_policy_verified=False)
expect_refused("T19 lifecycle_policy_verified=false 被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

r = fresh("t20")
fabricate_frozen(r)
fabricate_evidence(r, verified_at_utc=_ts(-48))
expect_refused("T20 证据超过 24 h 被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

r = fresh("t21")
fabricate_frozen(r)
fabricate_evidence(r)
ev = os.path.join(r, "results/s5_container_lifecycle_evidence.json")
os.rename(ev, ev + ".real")
os.symlink(ev + ".real", ev)
expect_refused("T21 证据文件本身是符号链接被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")

# ---------------------------------------------------------------- 正常路径 + P1
r = fresh("t22")
fabricate_frozen(r)
fabricate_evidence(r)
rc, out, err = run(r, "--mode", "freeze", *BASE)
seal = os.path.join(r, "results/s5_SEAL_v3.json")
man = os.path.join(r, "results/s5_freeze_manifest_v3.sha256")
anc = os.path.join(r, "results/S5 SEAL 锚定记录.jsonl")
ok = rc == 0 and os.path.exists(seal) and os.path.exists(man) and os.path.exists(anc)
case("T22 freeze 正常生成三件产物", ok, "rc=%d" % rc)

if ok:
    sb = json.load(open(seal, encoding="utf-8"))
    rec = json.loads(open(anc, encoding="utf-8").read().strip())
    import hashlib
    ev_sha = hashlib.sha256(open(os.path.join(
        r, "results/s5_container_lifecycle_evidence.json"), "rb").read()).hexdigest()
    ok2 = (sb["seq2_baseline"]["manifest_sha256"] == fz.SEQ2_MANIFEST_SHA256
           and sb["seq2_baseline"]["seal_sha256"] == fz.SEQ2_SEAL_SHA256
           and sb["lifecycle_gate"]["evidence_sha256"] == ev_sha
           and rec["seal_sha256"] == hashlib.sha256(open(seal, "rb").read()).hexdigest()
           and rec["lifecycle_evidence_sha256"] == ev_sha
           and sb["degraded_checks"])
    case("T23 SEAL/锚定记录绑定证据与序号2基准", ok2, "degraded=%d" % len(sb["degraded_checks"]))
else:
    case("T23 SEAL/锚定记录绑定证据与序号2基准", False, "T22 未产出")

expect_refused("T24 重复 freeze 被拒", r, ["--mode", "freeze"] + BASE, "REFUSED_OUTPUT_EXISTS")

# 锚定记录：JSON 合法但顶层非对象
r = fresh("t25")
fabricate_frozen(r)
fabricate_evidence(r)
open(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"), "w", encoding="utf-8").write("null\n")
expect_refused("T25 锚定行 null 被转成拒绝码", r, ["--mode", "freeze"] + BASE,
               "REFUSED_ANCHOR_MALFORMED")

r = fresh("t26")
fabricate_frozen(r)
fabricate_evidence(r)
open(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"), "w", encoding="utf-8").write("[]\n")
expect_refused("T26 锚定行数组被转成拒绝码", r, ["--mode", "freeze"] + BASE,
               "REFUSED_ANCHOR_MALFORMED")

r = fresh("t27")
fabricate_frozen(r)
fabricate_evidence(r)
rec = {"sequence": 2, "seal_file": "x", "seal_sha256": "0" * 64,
       "frozen_at_utc": "2026-12-07T06:04:49Z", "superseded_sequence": 1,
       "superseded_seal_sha256": "0" * 64, "manifest_sha256": "0" * 64,
       "prereg_sha256": "0" * 64, "tool_sha256": "0" * 64, "rehearsal": False,
       "lifecycle_evidence_sha256": None, "lifecycle_verified_at_utc": None}
open(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"), "w", encoding="utf-8").write(
    json.dumps(rec) + "\n" + json.dumps(rec))  # 末行无换行
expect_refused("T27 锚定记录末尾缺换行被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_ANCHOR_NO_TRAILING_NEWLINE")

# 并发：父进程持锁后子进程必须被拒
r = fresh("t28")
fabricate_frozen(r)
fabricate_evidence(r)
lock = fz.acquire_lock(os.path.realpath(r))
try:
    expect_refused("T28 并发 freeze 被锁拒绝", r, ["--mode", "freeze"] + BASE,
                   "REFUSED_CONCURRENT")
finally:
    lock.close()

# 未完成事务：只有 manifest
r = fresh("t29")
fabricate_frozen(r)
fabricate_evidence(r)
rc, out, err = run(r, "--mode", "freeze", *BASE)
os.remove(os.path.join(r, "results/s5_SEAL_v3.json"))
os.remove(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"))
expect_refused("T29 仅 manifest 的未完成事务被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_STATE_INCOMPLETE")

# 未完成事务：SEAL 已写、锚定缺失 → resolve-partial 收尾
r = fresh("t30")
fabricate_frozen(r)
fabricate_evidence(r)
run(r, "--mode", "freeze", *BASE)
os.remove(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"))
expect_refused("T30 SEAL 已写而锚定缺失被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_STATE_INCOMPLETE")
rc, out, err = run(r, "--mode", "resolve-partial", "--expect-state", "AFTER_SEAL", *BASE)
ok = rc == 0 and os.path.exists(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"))
case("T31 resolve-partial 受控补写锚定行", ok, "rc=%d" % rc)
rc, out, err = run(r, "--mode", "status")
case("T32 status 报告 ANCHORED", rc == 0 and "ANCHORED" in out, out.strip().split("\n")[0][:40])
expect_refused("T33 resolve 的 expect-state 不符被拒", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_MANIFEST"] + BASE,
               "REFUSED_STATE_MISMATCH")

# ---------------------------------------------------------------- P1-3 异常统一
r = fresh("t34")
expect_refused("T34 目录当 prereg 读取→IO 拒绝码", r,
               ["--mode", "check", "--prereg", "results/dcu_gfx936"],
               "REFUSED_IO_ERROR")

r = fresh("t35")
pp = os.path.join(r, "results/s5_prereg_v3_draft.json")
open(pp, "w", encoding="utf-8").write("[1,2,3]")
expect_refused("T35 prereg 顶层为数组→结构拒绝码", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_STRUCTURE_ERROR")

# 输出目标被替换为符号链接
r = fresh("t36")
fabricate_frozen(r)
fabricate_evidence(r)
os.makedirs(os.path.join(TMP, "outdir"), exist_ok=True)
os.symlink(os.path.join(TMP, "outdir", "seal.json"), os.path.join(r, "results/s5_SEAL_v3.json"))
expect_refused("T36 输出目标为符号链接被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_OUTPUT_IS_SYMLINK")


# ---------------------------------------------------------------- R2.3c 新增（P0-6..9 / P1-4..7）
ANCHOR = "results/S5 SEAL 锚定记录.jsonl"
SEAL = "results/s5_SEAL_v3.json"
MAN = "results/s5_freeze_manifest_v3.sha256"


def frozen_after_seal(tag):
    """造一个 AFTER_SEAL 现场：freeze 成功、锚定行被移除。"""
    r = fresh(tag)
    fabricate_frozen(r)
    fabricate_evidence(r)
    run(r, "--mode", "freeze", *BASE)
    os.remove(os.path.join(r, ANCHOR))
    return r


def tamper_seal(root, **over):
    p = os.path.join(root, SEAL)
    d = json.load(open(p, encoding="utf-8"))
    d.update(over)
    json.dump(d, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


# P0-6 恢复流程持锁
r = frozen_after_seal("t37")
_lk = fz.acquire_lock(os.path.realpath(r))
try:
    expect_refused("T37 持锁时 resolve-partial 被拒", r,
                   ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
                   "REFUSED_CONCURRENT")
finally:
    _lk.close()
rc, out, err = run(r, "--mode", "resolve-partial", "--expect-state", "AFTER_SEAL", *BASE)
_n1 = len([x for x in open(os.path.join(r, ANCHOR), encoding="utf-8").read().split("\n") if x.strip()])
case("T38 释放锁后 resolve 成功", rc == 0 and _n1 == 1, "rc=%d lines=%d" % (rc, _n1))
expect_refused("T39 第二次 resolve 被状态拦下", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
               "REFUSED_STATE_MISMATCH")
_n2 = len([x for x in open(os.path.join(r, ANCHOR), encoding="utf-8").read().split("\n") if x.strip()])
case("T40 锚定行未被重复追加", _n2 == 1, "lines=%d" % _n2)

# P0-8 锁文件安全
r = fresh("t41")
fabricate_frozen(r)
fabricate_evidence(r)
os.symlink(os.path.join(r, "results/s5_SEAL.json"),
           os.path.join(r, "results/.s5_freeze_v3_2.lock"))
expect_refused("T41 锁文件是符号链接被拒", r, ["--mode", "freeze"] + BASE, "REFUSED_LOCK_UNSAFE")

r = fresh("t42")
fabricate_frozen(r)
fabricate_evidence(r)
os.link(os.path.join(r, "results/s5_SEAL.json"),
        os.path.join(r, "results/.s5_freeze_v3_2.lock"))
expect_refused("T42 锁文件为硬链接被拒", r, ["--mode", "freeze"] + BASE, "REFUSED_LOCK_UNSAFE")

# P0-7 恢复流程完整性：SEAL 固定字段被篡改
r = frozen_after_seal("t43")
tamper_seal(r, sequence=2)
expect_refused("T43 SEAL sequence 被篡改→拒绝恢复", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
               "REFUSED_SEAL_UNTRUSTED")

r = frozen_after_seal("t44")
_d = json.load(open(os.path.join(r, SEAL), encoding="utf-8"))
_d["supersedes"]["seal_sha256"] = "0" * 64
json.dump(_d, open(os.path.join(r, SEAL), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T44 SEAL supersedes 被篡改→拒绝恢复", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
               "REFUSED_SEAL_UNTRUSTED")

r = frozen_after_seal("t45")
fabricate_evidence(r, verified_by="someone-else")
expect_refused("T45 生命周期证据被改→拒绝恢复", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
               "REFUSED_SEAL_UNTRUSTED")

r = frozen_after_seal("t46")
with open(os.path.join(r, MAN), "w", encoding="utf-8") as fh:
    fh.write("%s  s5_budget_v2r2_1.cu\n" % fz.sha256_file(os.path.join(r, "s5_budget_v2r2_1.cu")))
_msha = fz.sha256_file(os.path.join(r, MAN))
_d = json.load(open(os.path.join(r, SEAL), encoding="utf-8"))
_d["manifest_sha256"] = _msha
_d["manifest_entry_count"] = 1
json.dump(_d, open(os.path.join(r, SEAL), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T46 manifest 被换成哈希自洽的残表→拒绝恢复", r,
               ["--mode", "resolve-partial", "--expect-state", "AFTER_SEAL"] + BASE,
               "REFUSED_SEAL_UNTRUSTED")

# P0-9 锚定路径符号链接（在未解析路径上判定）
r = fresh("t47")
fabricate_frozen(r)
fabricate_evidence(r)
_t = os.path.join(r, "results/_anchor_target.jsonl")
open(_t, "w", encoding="utf-8").write('{"sequence": 2}\n')
os.symlink(_t, os.path.join(r, ANCHOR))
try:
    fz.parse_anchor(os.path.realpath(r), ANCHOR)
    _ok, _dt = False, "未拒绝"
except fz.Refused as e:
    _ok, _dt = e.code == "REFUSED_ANCHOR_MALFORMED", e.code
case("T47 root 内符号链接锚定文件被 parse_anchor 拒", _ok, _dt)

# P1-4 status 分层：presence 与 integrity
r = fresh("t48")
fabricate_frozen(r)
fabricate_evidence(r)
run(r, "--mode", "freeze", *BASE)
with open(os.path.join(r, SEAL), "a", encoding="utf-8") as fh:
    fh.write("\n")
rc, out, err = run(r, "--mode", "status")
case("T48 SEAL 被改后 status 报 integrity FAIL", rc == 1 and "integrity] FAIL" in out
     and "ANCHORED" in out, "rc=%d" % rc)

# P1-5 序号 2 历史锚定行必须等于固定基准
r = fresh("t49")
fabricate_frozen(r)
fabricate_evidence(r)
rec = {"sequence": 2, "seal_file": "results/s5_SEAL.json", "seal_sha256": "0" * 64,
       "frozen_at_utc": "2026-12-07T06:04:49+00:00", "superseded_sequence": 1,
       "superseded_seal_sha256": "1" * 64,
       "manifest_sha256": fz.SEQ2_MANIFEST_SHA256,
       "prereg_sha256": fz.SEQ2_EXPECTED["results/s5_prereg.json"],
       "tool_sha256": "2" * 64, "rehearsal": False,
       "lifecycle_evidence_sha256": None, "lifecycle_verified_at_utc": None}
open(os.path.join(r, ANCHOR), "w", encoding="utf-8").write(json.dumps(rec) + "\n")
expect_refused("T49 序号2 锚定行哈希不符固定基准被拒", r, ["--mode", "freeze"] + BASE,
               "REFUSED_ANCHOR_BASELINE")

# P1-6 绑定必需键
r = fresh("t50")
_pp = os.path.join(r, "results/s5_prereg_v3_draft.json")
_d = json.load(open(_pp, encoding="utf-8"))
_d["code_binding_r2_2_1"].pop("binary_sha256_remote_sm89")
json.dump(_d, open(_pp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
expect_refused("T50 缺 sm_89 哨兵必需键被拒", r,
               ["--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json"],
               "REFUSED_BINDING_KEY_MISSING")

print()
bad = [c for c in CASES if not c[1]]
print("SELFTEST %s（%d/%d）" % ("PASS" if not bad else "FAIL", len(CASES) - len(bad), len(CASES)))
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(0 if not bad else 1)