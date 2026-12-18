#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3_selftest.py — 冻结工具的正向演练与负向测试

覆盖审核方要求的四类拒绝：错误序号、缺失文件、哈希不匹配、重复生成；
另外验证序号隔离、序号 2 链复核、外部锚定可追溯性。

运行：python3 s5_freeze_v3_selftest.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="s5fz3_")
CASES = []


def fresh(tag):
    d = os.path.join(TMP, "root_" + tag)
    shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("_rehearsal_seq3", "__pycache__"))
    return d


def run(root, *args):
    p = subprocess.run([sys.executable, os.path.join(root, "s5_freeze_v3.py"), "--root", root, *args],
                       capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def fabricate_frozen(root):
    """把草案伪造成已冻结且已批准的 prereg，只用于测试工具的门槛，不代表真实状态。"""
    d = json.load(open(os.path.join(root, "results/s5_prereg_v3_draft.json"), encoding="utf-8"))
    d["status"] = "FROZEN"
    d["execution_approved"] = True
    d["frozen_at_utc"] = "2026-12-09T00:00:00Z"
    json.dump(d, open(os.path.join(root, "results/s5_prereg_v3.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)


def _ts(offset_h=0.0):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(hours=offset_h)).strftime("%Y-%m-%dT%H:%M:%SZ")


def fabricate_evidence(root, **over):
    """伪造生命周期与持久化证据，仅用于测试门槛分支，不代表真实环境已核实。"""
    ev = {
        "reclaim_policy": "TEST-FIXTURE：任务结束后容器保留 30 分钟（占位）",
        "idle_suspend_policy": "TEST-FIXTURE：无空闲休眠（占位）",
        "max_runtime_policy": "TEST-FIXTURE：单容器最长 24 h（占位）",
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
    print("%-46s %s %s" % (name, "PASS" if cond else "FAIL", detail))


# T1 check 模式只读
r = fresh("t1")
rc, out, err = run(r, "--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json")
case("T1 check 模式不落盘", rc == 0 and "未写入任何文件" in out
     and not os.path.exists(os.path.join(r, "results/s5_freeze_manifest_v3.sha256")), "rc=%d" % rc)

# T2 演练模式：写演练目录，不碰正式路径
r = fresh("t2")
rc, out, err = run(r, "--mode", "rehearsal", "--prereg", "results/s5_prereg_v3_draft.json")
ok = (rc == 0
      and os.path.exists(os.path.join(r, "results/_rehearsal_seq3/s5_SEAL_v3_REHEARSAL.json"))
      and not os.path.exists(os.path.join(r, "results/s5_SEAL_v3.json"))
      and '"rehearsal": true' in open(os.path.join(r, "results/_rehearsal_seq3/s5_SEAL_v3_REHEARSAL.json"),
                                     encoding="utf-8").read())
case("T2 rehearsal 只写演练区且标记 rehearsal", ok, "rc=%d" % rc)

# T3 正式模式遇到草案 → 缺失（因为正式 prereg 不存在）
r = fresh("t3")
rc, out, err = run(r, "--mode", "freeze")
case("T3 freeze 缺正式 prereg 被拒", rc == 3 and "REFUSED_MISSING_INPUT" in err, err.strip()[:60])

# T4 伪造冻结 prereg 后正式生成成功
r = fresh("t4")
fabricate_frozen(r)
fabricate_evidence(r)
rc, out, err = run(r, "--mode", "freeze")
seal = os.path.join(r, "results/s5_SEAL_v3.json")
man = os.path.join(r, "results/s5_freeze_manifest_v3.sha256")
case("T4 freeze 成功生成 manifest 与 SEAL", rc == 0 and os.path.exists(seal) and os.path.exists(man),
     "rc=%d" % rc)

# T5 重复生成被拒
rc2, out2, err2 = run(r, "--mode", "freeze")
case("T5 重复生成被拒", rc2 == 3 and "REFUSED_OUTPUT_EXISTS" in err2, err2.strip()[:60])

# T6 删掉输出但保留锚定记录 → 仍拒
os.remove(seal)
os.remove(man)
rc3, out3, err3 = run(r, "--mode", "freeze")
case("T6 锚定记录已存在时拒绝重生成", rc3 == 3 and "REFUSED_ANCHOR_DUPLICATE" in err3, err3.strip()[:60])

# T11（复用 T4 产物）锚定可追溯
if os.path.exists(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl")):
    import hashlib
    line = open(os.path.join(r, "results/S5 SEAL 锚定记录.jsonl"), encoding="utf-8").read().strip()
    rec = json.loads(line)
    seal_hash_now = hashlib.sha256(open(seal, "rb").read()).hexdigest() if os.path.exists(seal) else rec["seal_sha256"]
    case("T11 锚定记录含完整 SEAL 哈希与替代链",
         len(rec["seal_sha256"]) == 64 and rec["sequence"] == 3
         and len(rec["superseded_seal_sha256"]) == 64 and rec["superseded_sequence"] == 2
         and rec["frozen_at_utc"]
         and seal_hash_now == rec["seal_sha256"],
         "seq=%d" % rec["sequence"])

# T7 错误序号
r = fresh("t7")
rc, out, err = run(r, "--mode", "check", "--sequence", "2", "--prereg", "results/s5_prereg_v3_draft.json")
case("T7 sequence=2 被拒", rc == 3 and "REFUSED_SEQUENCE" in err, err.strip()[:60])

# T8 缺失输入
r = fresh("t8")
os.remove(os.path.join(r, "results/dcu_gfx936/k40.json"))
rc, out, err = run(r, "--mode", "check", "--prereg", "results/s5_prereg_v3_draft.json")
case("T8 缺输入被拒", rc == 3 and "REFUSED_MISSING_INPUT" in err, err.strip()[:60])

# T9 哈希不匹配（改一个字节的源码）
r = fresh("t9")
fabricate_frozen(r)
p = os.path.join(r, "s5_budget_v2r2_1.cu")
data = bytearray(open(p, "rb").read())
data[-1] = data[-1] ^ 0x01
open(p, "wb").write(data)
rc, out, err = run(r, "--mode", "freeze")
case("T9 绑定哈希不匹配被拒", rc == 3 and "REFUSED_BINDING_MISMATCH" in err, err.strip()[:70])

# T10 破坏序号 2 冻结链
r = fresh("t10")
fabricate_frozen(r)
p = os.path.join(r, "results/s5_smoke_full.log")
if os.path.exists(p):
    open(p, "ab").write(b"\n")
rc, out, err = run(r, "--mode", "freeze")
case("T10 序号 2 链损坏被拒", rc == 3 and "REFUSED_SEQ2_CHAIN" in err, err.strip()[:70])

# T12 序号隔离（单元级）
sys.path.insert(0, HERE)
import s5_freeze_v3 as fz
try:
    fz.check_isolation(["results/s5_SEAL.json"])
    ok = False
except fz.Refused as e:
    ok = e.code == "REFUSED_INPUT_IS_SEQ2"
case("T12 输入含序号 2 冻结件被拒", ok)

# T13 冻结已批准但缺生命周期证据
r13 = fresh("t13")
fabricate_frozen(r13)
rc, out, err = run(r13, "--mode", "freeze")
case("T13 缺生命周期证据被拒", rc == 3 and "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED" in err
     and not os.path.exists(os.path.join(r13, "results/s5_SEAL_v3.json")), err.strip()[:52])

# T14 持久化路径落在 /workspace
r14 = fresh("t14")
fabricate_frozen(r14)
fabricate_evidence(r14, persistent_storage_path="/workspace/pqb_out")
rc, out, err = run(r14, "--mode", "freeze")
case("T14 持久化路径在 /workspace 被拒", rc == 3 and "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED" in err,
     err.strip()[-52:])

# T15 生命周期策略未验证
r15 = fresh("t15")
fabricate_frozen(r15)
fabricate_evidence(r15, lifecycle_policy_verified=False)
rc, out, err = run(r15, "--mode", "freeze")
case("T15 lifecycle_policy_verified=false 被拒", rc == 3 and "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED" in err,
     err.strip()[-52:])

# T16 证据陈旧（48 h 前）
r16 = fresh("t16")
fabricate_frozen(r16)
fabricate_evidence(r16, verified_at_utc=_ts(-48))
rc, out, err = run(r16, "--mode", "freeze")
case("T16 证据超过 24 h 被拒", rc == 3 and "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED" in err, err.strip()[-52:])

# T17 成功路径：证据哈希进入 SEAL、锚定记录与 manifest
r17 = fresh("t17")
fabricate_frozen(r17)
fabricate_evidence(r17)
rc, out, err = run(r17, "--mode", "freeze")
sealp = os.path.join(r17, "results/s5_SEAL_v3.json")
evp = os.path.join(r17, "results/s5_container_lifecycle_evidence.json")
ok = False
if rc == 0 and os.path.exists(sealp):
    import hashlib as _hl
    sb = json.load(open(sealp, encoding="utf-8"))
    lg = sb.get("lifecycle_gate") or {}
    ar = [json.loads(x) for x in open(os.path.join(r17, "results/S5 SEAL 锚定记录.jsonl"),
                                      encoding="utf-8").read().splitlines() if x.strip()][0]
    ev_sha = _hl.sha256(open(evp, "rb").read()).hexdigest()
    man_txt = open(os.path.join(r17, "results/s5_freeze_manifest_v3.sha256"), encoding="utf-8").read()
    ok = (lg.get("evidence_sha256") == ev_sha
          and lg.get("persistent_storage_path") == "/mnt/persist/pqb_s5"
          and ar.get("lifecycle_evidence_sha256") == ev_sha
          and ar.get("lifecycle_verified_at_utc") == lg.get("verified_at_utc")
          and ("%s  results/s5_container_lifecycle_evidence.json" % ev_sha) in man_txt)
case("T17 证据哈希写入 SEAL/锚定/manifest", ok, "rc=%d" % rc)

print()
bad = [c for c in CASES if not c[1]]
print("SELFTEST %s（%d/%d）" % ("PASS" if not bad else "FAIL", len(CASES) - len(bad), len(CASES)))
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(0 if not bad else 1)