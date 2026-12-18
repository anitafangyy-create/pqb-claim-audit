#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3.py — S5 序号 3（DCU 平台）冻结工具

设计原则（对应审核方要求）：

1. 序号隔离：硬编码 SEQUENCE_REQUIRED = 3；任何 --sequence 不等于 3 的调用直接拒绝；
   输入清单里不得出现序号 2 的冻结件，输出文件名与序号 2 完全不同名。
2. 门槛检查：输入必须存在且非空；prereg 必须 status=FROZEN、execution_approved=true、
   sequence_planned=3、frozen_at_utc 非空；prereg 内 code_binding 记录的哈希必须与实际文件一致；
   序号 2 冻结链必须先复核通过（因为 SEAL 要引用它的 SEAL 哈希）。
3. 重复生成保护：输出文件已存在即拒绝；锚定记录里已有 sequence=3 即拒绝。
4. SEAL 外部锚定：SEAL 文件不哈希自身；写完 SEAL 后由本工具计算其完整 64 位 SHA-256，
   追加写入独立的 append-only 记录（JSONL 一行一条），包含 sequence、冻结时间、
   被替代的序号 2 SEAL 完整哈希、manifest 与 prereg 哈希、工具自身哈希。
5. 容器生命周期硬性前置（审核方 R2.3a）：freeze 模式必须先通过 check_container_lifecycle()，
   证据文件 results/s5_container_lifecycle_evidence.json 未提供、字段不全、任一布尔未置 true、
   持久化路径落在 /workspace、或证据超过 24 h，一律 REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED（exit 3）。
6. 三种模式：
   - check     ：只读，打印将要写入的内容，不落盘
   - rehearsal ：演练，写入 results/_rehearsal_seq3/ 且文件名带 _REHEARSAL，
                 SEAL 内标 rehearsal=true，绝不触碰正式路径与正式锚定记录
   - freeze    ：正式生成（仅当 prereg 已 FROZEN 且执行已批准）
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

SEQUENCE_REQUIRED = 3
SEQ_PREV = 2

MANIFEST_NAME = "results/s5_freeze_manifest_v3.sha256"
SEAL_NAME = "results/s5_SEAL_v3.json"
ANCHOR_NAME = "results/S5 SEAL 锚定记录.jsonl"
REHEARSAL_DIR = "results/_rehearsal_seq3"

# 容器生命周期与持久化证据（硬性前置；审核方 R2.3a 裁定）
LIFECYCLE_EVIDENCE_NAME = "results/s5_container_lifecycle_evidence.json"
LIFECYCLE_MAX_AGE_HOURS = 24
LIFECYCLE_STR_FIELDS = ("reclaim_policy", "idle_suspend_policy", "max_runtime_policy",
                        "persistent_storage_path", "evidence_source", "verified_by")
LIFECYCLE_BOOL_FIELDS = ("lifecycle_policy_verified", "persistent_storage_verified",
                         "checkpoint_restore_verified")

# 序号 2 的冻结件：既不能被当作输入，也不能被覆盖
SEQ2_FILES = {
    "results/s5_prereg.json",
    "results/s5_freeze_manifest.sha256",
    "results/s5_SEAL.json",
    "results/S5 预注册审计日志.md",
}

# 序号 3 输入的显式清单（顺序无关，写 manifest 时按路径排序）
INPUTS = [
    "results/s5_prereg_v3.json",
    "s5_budget_v2r2_1.cu",
    "results/dcu_gfx936/s5_budget_v2r2_1_hip.cpp",
    "s5_analyze_v2r2_1.py",
    "s5_analyze_v2r2_1_selftest.py",
    "s5_equiv_lib.py",
    "s5_prereg_v3_draft_v2r2_1.py",
    "s5_freeze_v3.py",
    "results/S5 平台变更裁定记录（R2.3）.md",
    "results/S5 DCU（gfx936）平台移植与等价性验证 D1.md",
    "results/dcu_gfx936/dcu_probe_k8.json",
    "results/dcu_gfx936/c8a.json",
    "results/dcu_gfx936/c8b.json",
    "results/dcu_gfx936/m1a.json",
    "results/dcu_gfx936/m1b.json",
    "results/dcu_gfx936/m1c.json",
    "results/dcu_gfx936/k40.json",
    "results/dcu_gfx936/perf_1.json",
    "results/dcu_gfx936/perf_2.json",
    "results/dcu_gfx936/perf_3.json",
]


class Refused(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def refuse_on(cond, code, msg):
    if cond:
        raise Refused(code, msg)


def check_sequence(seq):
    refuse_on(seq != SEQUENCE_REQUIRED, "REFUSED_SEQUENCE",
              "只接受 sequence=%d，收到 %s" % (SEQUENCE_REQUIRED, seq))


def check_isolation(paths):
    for p in paths:
        refuse_on(p in SEQ2_FILES, "REFUSED_INPUT_IS_SEQ2",
                  "输入清单包含序号 2 冻结件：%s" % p)


def check_inputs(root, paths):
    missing = [p for p in paths if not os.path.exists(os.path.join(root, p))]
    refuse_on(bool(missing), "REFUSED_MISSING_INPUT", "缺少输入文件：%s" % ", ".join(missing))
    empty = [p for p in paths if os.path.getsize(os.path.join(root, p)) == 0]
    refuse_on(bool(empty), "REFUSED_EMPTY_INPUT", "输入文件为空：%s" % ", ".join(empty))


def load_json(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return json.load(fh)


def check_prereg(prereg, mode):
    if mode == "freeze":
        refuse_on(prereg.get("status") != "FROZEN", "REFUSED_PREREG_NOT_FROZEN",
                  "prereg.status=%r，正式冻结要求 FROZEN" % prereg.get("status"))
        refuse_on(prereg.get("execution_approved") is not True, "REFUSED_PREREG_NOT_APPROVED",
                  "prereg.execution_approved=%r，未获批准不得生成 SEAL" % prereg.get("execution_approved"))
        refuse_on(not prereg.get("frozen_at_utc"), "REFUSED_PREREG_NOT_FROZEN",
                  "prereg.frozen_at_utc 为空")
    else:
        refuse_on(prereg.get("status") not in ("FROZEN", "DRAFT_FOR_REVIEW"), "REFUSED_PREREG_STATUS",
                  "演练模式只接受 FROZEN 或 DRAFT_FOR_REVIEW，收到 %r" % prereg.get("status"))
    refuse_on(prereg.get("sequence_planned") != SEQUENCE_REQUIRED, "REFUSED_PREREG_SEQUENCE_MISMATCH",
              "prereg.sequence_planned=%r，应为 %d" % (prereg.get("sequence_planned"), SEQUENCE_REQUIRED))


def check_bindings(root, prereg):
    """prereg 里 code_binding 记录的哈希必须与磁盘一致；哨兵值跳过。"""
    binding = prereg.get("code_binding_r2_2_1") or {}
    bad = []
    for name, expect in binding.items():
        if not isinstance(expect, str) or len(expect) != 64:
            continue  # NOT_APPLICABLE_* / 说明性字段
        cand = name.split("（")[0]
        if cand.startswith("results/"):
            rel = cand
        elif cand.endswith(".cpp"):
            rel = "results/dcu_gfx936/" + cand
        else:
            rel = cand
        if not os.path.exists(os.path.join(root, rel)):
            continue
        got = sha256_file(os.path.join(root, rel))
        if got != expect:
            bad.append("%s: 期望 %s… 实际 %s…" % (rel, expect[:12], got[:12]))
    refuse_on(bool(bad), "REFUSED_BINDING_MISMATCH",
              "code_binding 与实际文件不一致：" + "; ".join(bad))


def verify_seq2_chain(root):
    """序号 2 的 manifest 必须逐项复核通过，返回其条目数。"""
    mpath = os.path.join(root, "results/s5_freeze_manifest.sha256")
    refuse_on(not os.path.exists(mpath), "REFUSED_SEQ2_CHAIN", "找不到序号 2 manifest")
    n_ok, bad = 0, []
    with open(mpath, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                bad.append("无法解析的行: " + line)
                continue
            h, rel = parts[0], parts[1].lstrip("*").strip()
            if rel.startswith("./"):
                rel = rel[2:]
            fp = os.path.join(root, rel)
            if not os.path.exists(fp):
                bad.append("文件缺失: " + rel)
                continue
            if sha256_file(fp) != h:
                bad.append("哈希不符: " + rel)
                continue
            n_ok += 1
    refuse_on(bool(bad), "REFUSED_SEQ2_CHAIN",
              "序号 2 冻结链复核失败（%d 项异常）：%s" % (len(bad), "; ".join(bad[:5])))
    refuse_on(n_ok == 0, "REFUSED_SEQ2_CHAIN", "序号 2 manifest 为空")
    return n_ok


def seq2_seal_sha(root):
    p = os.path.join(root, "results/s5_SEAL.json")
    refuse_on(not os.path.exists(p), "REFUSED_SEQ2_CHAIN", "找不到序号 2 SEAL")
    return sha256_file(p)


def _parse_utc(txt):
    return datetime.strptime(txt, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def check_container_lifecycle(root):
    """freeze 模式的硬性前置：容器生命周期与结果持久化必须已验证。

    任何一项不满足都以 REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED 拒绝，且发生在写入任何文件之前。
    """
    code = "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED"
    p = os.path.join(root, LIFECYCLE_EVIDENCE_NAME)
    refuse_on(not os.path.exists(p), code,
              "缺少容器生命周期与持久化证据：%s；未验证前不得生成 manifest_v3 与 SEAL3" % LIFECYCLE_EVIDENCE_NAME)
    try:
        with open(p, encoding="utf-8") as fh:
            ev = json.load(fh)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise Refused(code, "证据文件不是合法 JSON：%s" % LIFECYCLE_EVIDENCE_NAME)
    refuse_on(not isinstance(ev, dict), code, "证据文件顶层不是对象")

    missing = [k for k in LIFECYCLE_STR_FIELDS + LIFECYCLE_BOOL_FIELDS + ("verified_at_utc",) if k not in ev]
    refuse_on(bool(missing), code, "证据缺少字段：%s" % ", ".join(missing))

    for k in LIFECYCLE_STR_FIELDS:
        refuse_on(not isinstance(ev[k], str) or not ev[k].strip(), code,
                  "字段 %s 必须是非空字符串，实际为 %r" % (k, ev[k]))
    for k in LIFECYCLE_BOOL_FIELDS:
        refuse_on(ev[k] is not True, code, "字段 %s 必须恰为 true，实际为 %r" % (k, ev[k]))

    path = ev["persistent_storage_path"]
    refuse_on(not path.startswith("/"), code, "persistent_storage_path 必须是绝对路径：%r" % path)
    norm = os.path.normpath(path)
    refuse_on(norm == "/workspace" or norm.startswith("/workspace/"), code,
              "persistent_storage_path 落在 /workspace（容器 overlay，重建即丢失）：%r" % path)

    try:
        ts = _parse_utc(ev["verified_at_utc"])
    except (ValueError, TypeError):
        raise Refused(code, "verified_at_utc 不是 YYYY-MM-DDTHH:MM:SSZ：%r" % (ev["verified_at_utc"],))
    age_h = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
    refuse_on(age_h < -0.25, code, "verified_at_utc 位于未来：%s" % ev["verified_at_utc"])
    refuse_on(age_h > LIFECYCLE_MAX_AGE_HOURS, code,
              "证据已陈旧：verified_at_utc=%s 距今 %.1f h，超过 %d h 上限"
              % (ev["verified_at_utc"], age_h, LIFECYCLE_MAX_AGE_HOURS))
    return sha256_file(p), ev


def check_outputs_free(root, names):
    for n in names:
        refuse_on(os.path.exists(os.path.join(root, n)), "REFUSED_OUTPUT_EXISTS",
                  "输出已存在，拒绝重复生成：%s" % n)


def check_anchor_no_dup(root, anchor_rel):
    p = os.path.join(root, anchor_rel)
    if not os.path.exists(p):
        return
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                raise Refused("REFUSED_ANCHOR_MALFORMED", "锚定记录存在无法解析的行")
            refuse_on(rec.get("sequence") == SEQUENCE_REQUIRED, "REFUSED_ANCHOR_DUPLICATE",
                      "锚定记录里已存在 sequence=%d，拒绝重复生成" % SEQUENCE_REQUIRED)


def collect_manifest(root, inputs):
    entries = []
    for rel in sorted(inputs):
        entries.append((sha256_file(os.path.join(root, rel)), rel))
    return entries


def write_manifest(root, rel_out, entries):
    path = os.path.join(root, rel_out)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for h, rel in entries:
            fh.write("%s  %s\n" % (h, rel))
    return sha256_file(path)


def build_seal(prereg_sha, manifest_sha, prev_seal_sha, tool_sha, rehearsal, lifecycle_gate):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema": "pqb-s5-seal/v3",
        "sequence": SEQUENCE_REQUIRED,
        "rehearsal": bool(rehearsal),
        "frozen_at_utc": now,
        "prereg_sha256": prereg_sha,
        "manifest_sha256": manifest_sha,
        "platform": "Hygon DCU gfx936 / DTK 26.04 / hipcc 6.3.26113",
        "supersedes": {"sequence": SEQ_PREV, "seal_sha256": prev_seal_sha},
        "self_hash_rule": "SEAL 不含自身哈希；其文件哈希写入外部锚定记录，避免循环哈希",
        "tool": {"name": "s5_freeze_v3.py", "sha256": tool_sha},
        "lifecycle_gate": lifecycle_gate,
    }


def append_anchor(root, rel, seal_rel, seal_sha, seal_body):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    rec = {
        "sequence": SEAL_SEQ(seal_body),
        "seal_file": seal_rel,
        "seal_sha256": seal_sha,
        "frozen_at_utc": seal_body["frozen_at_utc"],
        "superseded_sequence": SEQ_PREV,
        "superseded_seal_sha256": seal_body["supersedes"]["seal_sha256"],
        "manifest_sha256": seal_body["manifest_sha256"],
        "prereg_sha256": seal_body["prereg_sha256"],
        "tool_sha256": seal_body["tool"]["sha256"],
        "rehearsal": seal_body["rehearsal"],
        "lifecycle_evidence_sha256": (seal_body.get("lifecycle_gate") or {}).get("evidence_sha256"),
        "lifecycle_verified_at_utc": (seal_body.get("lifecycle_gate") or {}).get("verified_at_utc"),
    }
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    return rec


def SEAL_SEQ(b):
    return b["sequence"]


def run(root, mode, seq, prereg_rel):
    check_sequence(seq)
    check_isolation(INPUTS)

    if mode == "rehearsal":
        manifest_rel = os.path.join(REHEARSAL_DIR, "s5_freeze_manifest_v3_REHEARSAL.sha256")
        seal_rel = os.path.join(REHEARSAL_DIR, "s5_SEAL_v3_REHEARSAL.json")
        anchor_rel = os.path.join(REHEARSAL_DIR, "S5 SEAL 锚定记录_REHEARSAL.jsonl")
    else:
        manifest_rel = MANIFEST_NAME
        seal_rel = SEAL_NAME
        anchor_rel = ANCHOR_NAME

    inputs = list(INPUTS)
    if prereg_rel != "results/s5_prereg_v3.json":
        inputs = [prereg_rel] + [p for p in inputs if p != "results/s5_prereg_v3.json"]

    check_inputs(root, inputs)
    n_seq2 = verify_seq2_chain(root)
    prev_seal = seq2_seal_sha(root)
    prereg = load_json(root, prereg_rel)
    check_prereg(prereg, mode)
    check_bindings(root, prereg)

    lifecycle_gate = None
    if mode == "freeze":
        ev_sha, ev = check_container_lifecycle(root)
        lifecycle_gate = {
            "evidence_file": LIFECYCLE_EVIDENCE_NAME,
            "evidence_sha256": ev_sha,
            "verified_at_utc": ev["verified_at_utc"],
            "verified_by": ev["verified_by"],
            "evidence_source": ev["evidence_source"],
            "persistent_storage_path": ev["persistent_storage_path"],
            "reclaim_policy": ev["reclaim_policy"],
            "idle_suspend_policy": ev["idle_suspend_policy"],
            "max_runtime_policy": ev["max_runtime_policy"],
            "checkpoint_restore_verified": ev["checkpoint_restore_verified"],
        }
        if LIFECYCLE_EVIDENCE_NAME not in inputs:
            inputs.append(LIFECYCLE_EVIDENCE_NAME)
    elif os.path.exists(os.path.join(root, LIFECYCLE_EVIDENCE_NAME)):
        inputs.append(LIFECYCLE_EVIDENCE_NAME)

    if mode != "check":
        check_outputs_free(root, [manifest_rel, seal_rel])
        check_anchor_no_dup(root, anchor_rel)

    entries = collect_manifest(root, inputs)
    tool_sha = sha256_file(os.path.join(root, "s5_freeze_v3.py"))
    prereg_sha = sha256_file(os.path.join(root, prereg_rel))

    print("[mode] %s" % mode)
    print("[seq ] %d (supersedes %d)" % (SEQUENCE_REQUIRED, SEQ_PREV))
    print("[seq2] manifest 复核通过 %d 项；SEAL sha256=%s" % (n_seq2, prev_seal))
    if lifecycle_gate:
        print("[life] 生命周期门槛通过：%s  sha256=%s  验证时间=%s 持久化=%s"
              % (LIFECYCLE_EVIDENCE_NAME, lifecycle_gate["evidence_sha256"],
                 lifecycle_gate["verified_at_utc"], lifecycle_gate["persistent_storage_path"]))
    else:
        print("[life] %s 模式不校验生命周期门槛（仅 freeze 强制）" % mode)
    print("[man ] %s（%d 项）" % (manifest_rel, len(entries)))
    for h, rel in entries:
        print("       %s  %s" % (h, rel))

    if mode == "check":
        print("[dry ] 未写入任何文件（check 模式）")
        return 0

    manifest_sha = write_manifest(root, manifest_rel, entries)
    seal = build_seal(prereg_sha, manifest_sha, prev_seal, tool_sha, mode == "rehearsal", lifecycle_gate)
    spath = os.path.join(root, seal_rel)
    with open(spath, "w", encoding="utf-8") as fh:
        json.dump(seal, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    seal_sha = sha256_file(spath)
    rec = append_anchor(root, anchor_rel, seal_rel, seal_sha, seal)

    print("[seal] %s  sha256=%s" % (seal_rel, seal_sha))
    print("[anch] %s += 1 行（sequence=%d）" % (anchor_rel, rec["sequence"]))
    if mode == "rehearsal":
        print("[note] 演练产物，不是冻结件；正式路径与正式锚定记录均未被触碰")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["check", "rehearsal", "freeze"], default="check")
    ap.add_argument("--sequence", type=int, default=SEQUENCE_REQUIRED)
    ap.add_argument("--prereg", default="results/s5_prereg_v3.json")
    ap.add_argument("--root", default=os.path.dirname(os.path.abspath(__file__)))
    a = ap.parse_args(argv)
    try:
        return run(os.path.abspath(a.root), a.mode, a.sequence, a.prereg)
    except Refused as e:
        print("REFUSED %s: %s" % (e.code, e.msg), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())