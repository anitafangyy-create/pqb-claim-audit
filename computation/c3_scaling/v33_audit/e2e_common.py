#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_common.py — 端到端与崩溃注入共用的"夹具副本"构造与调用工具。

原则：
  * 一律在临时目录的**副本**里操作，源目录 results/ 与序号 2 链只读；
  * 副本里伪造的三件输入（prereg v3、lifecycle 证据）都带明标记，
    任何结果只用于验证工具行为，不构成实验证据。
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
C3 = os.path.dirname(HERE)
SRC = os.environ.get("S5_TOOL_SRC") or os.path.join(C3, "s5_freeze_v3_3.py")
PROBE = os.path.join(HERE, "crash_probe.py")
PREREG_DRAFT = os.path.join(C3, "results", "s5_prereg_v3_draft.json")

IGNORE = shutil.ignore_patterns("__pycache__", "v33_audit", "*.lock", "logs")

E2E_MARK = "SYNTHETIC_E2E_FIXTURE"


def make_copy(name):
    """把 c3_scaling 整目录复制到临时目录，返回副本绝对路径。"""
    root = tempfile.mkdtemp(prefix="s5v33_%s_" % name)
    dst = os.path.join(root, "c3")
    shutil.copytree(C3, dst, ignore=IGNORE, symlinks=True)
    return dst


def write_prereg(root, frozen_at_utc):
    """以草案为底，改成 freeze 接受的 FROZEN + execution_approved=true。"""
    with open(PREREG_DRAFT, encoding="utf-8") as fh:
        draft = json.load(fh)
    draft["status"] = "FROZEN"
    draft["execution_approved"] = True
    draft["sequence_planned"] = 3
    draft["frozen_at_utc"] = frozen_at_utc
    draft["_synthetic_note"] = (
        "%s：由 e2e 夹具生成，仅用于验证工具行为，不得当作正式预注册文件"
        % E2E_MARK)
    path = os.path.join(root, "results", "s5_prereg_v3.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(draft, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    return path


def write_lifecycle(root, persist_dir, verified_at_utc):
    os.makedirs(persist_dir, exist_ok=True)
    ev = {
        "reclaim_policy": "%s 回收策略占位：保留 7 天" % E2E_MARK,
        "idle_suspend_policy": "%s 空闲挂起策略占位：不挂起" % E2E_MARK,
        "max_runtime_policy": "%s 最长运行策略占位：6 h" % E2E_MARK,
        "persistent_storage_path": persist_dir,
        "evidence_source": "%s 本地临时目录" % E2E_MARK,
        "verified_by": "synthetic-e2e",
        "lifecycle_policy_verified": True,
        "persistent_storage_verified": True,
        "checkpoint_restore_verified": True,
        "verified_at_utc": verified_at_utc,
    }
    path = os.path.join(root, "results",
                        "s5_container_lifecycle_evidence.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(ev, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    return path


def now_iso():
    # 工具只接受 YYYY-MM-DDTHH:MM:SS+00:00，带毫秒或 Z 都会被 parse_ts 拒绝
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def run(root, args, crash_point=None, timeout=300):
    """在本副本上调用工具（或经崩溃探针调用），返回 (rc, 合并输出)。"""
    cmd = [sys.executable, SRC] + list(args) + ["--root", root]
    env = dict(os.environ)
    env.pop("S5_CRASH_POINT", None)
    env.pop("S5_TOOL", None)
    if crash_point:
        cmd = [sys.executable, PROBE] + list(args) + ["--root", root]
        env["S5_TOOL"] = SRC
        env["S5_CRASH_POINT"] = crash_point
    proc = subprocess.run(cmd, cwd=root, env=env, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def field(out, label):
    """从 stdout 取 [label] 行的关键字段。"""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("[%s" % label):
            return s
    return ""


def txn_of(out):
    tag = field(out, "intent")
    parts = tag.replace("]", " ").split()
    return parts[-1] if parts else ""


def seal_of(out):
    tag = field(out, "SEAL")
    parts = tag.replace("]", " ").split()
    return parts[-1] if parts else ""


def load_status(root):
    rc, out = run(root, ["status"])
    return rc, out