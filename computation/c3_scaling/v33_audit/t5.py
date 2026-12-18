#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""t5.py — §13 SEAL/生命周期门槛核验 + §14 commit 拒绝路径的零写入检查

§13 覆盖（G 组）：SEAL 顶层 16 键集合、11 键 lifecycle_gate 全等、supersedes 固定
基准、tool 哈希、rehearsal/sequence/schema、manifest 复算条目数、optional_binaries
值域。每一个篡改都必须被拒绝。

§14 覆盖（D 组）：commit 的 C1（状态）、C2/C3（外部哈希）、C4（意图分叉）、C7
（绑定候选）在拒绝时不得新增锚定行或终态——拒绝等于零写入。

全部在临时副本内进行；不触碰项目 results/。
"""

import hashlib
import json
import os
import shutil
import sys

import e2e_common as C

FAILS = []
N = [0]


def check(cond, name, detail=""):
    N[0] += 1
    if cond:
        print("  PASS  %s" % (name,))
    else:
        print("  FAIL  %s%s" % (name, ("  | " + detail) if detail else ""))
        FAILS.append(name)


def prepare(tag):
    root = C.make_copy(tag)
    st = C.now_iso()
    C.write_prereg(root, st)
    C.write_lifecycle(root, os.path.join(os.path.dirname(root), "persist"), st)
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    assert rc == 0, out[-400:]
    return root, C.txn_of(out), C.seal_of(out)


def seal_path(root):
    return os.path.join(root, "results", "s5_SEAL_v3.json")


def load_seal(root):
    return json.loads(open(seal_path(root), encoding="utf-8").read())


def write_seal(root, obj):
    raw = (json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")) + "\n").encode("utf-8")
    open(seal_path(root), "wb").write(raw)
    return hashlib.sha256(raw).hexdigest()


def rows(root, name):
    path = os.path.join(root, "results", name)
    if not os.path.exists(path):
        return 0, None
    raw = open(path, "rb").read()
    return len([x for x in raw.decode("utf-8").splitlines() if x.strip()]), hashlib.sha256(raw).hexdigest()


def footprint(root):
    return {n: rows(root, n) for n in ("S5 SEAL 锚定记录.jsonl",
                                       "_s5_txn_terminal.jsonl")}


def gate_tamper(tag, mutate, name, expect="SEAL"):
    """改 SEAL 的一个字段后用新哈希 commit：必须被拒绝且零写入。"""
    root, txn, _ = prepare(tag)
    seal = load_seal(root)
    mutate(seal)
    new_sha = write_seal(root, seal)
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", new_sha,
                           "--allow-remote-unverified"])
    after = footprint(root)
    check(rc == 4 and "REFUSED" in out and expect in out,
          "%s → 拒绝" % (name,), out.strip().splitlines()[-1][:160] if out.strip() else "")
    check(before == after, "%s → 零写入（无锚定行/终态新增）" % (name,))
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_g():
    print("[§13] SEAL 与生命周期门槛：11 键全等、16 键集合、固定基准")
    gate_tamper("g1", lambda s: s["lifecycle_gate"].update(verified_by="someone-else"),
                "G1 gate.verified_by 被改")
    gate_tamper("g2", lambda s: s["lifecycle_gate"].update(extra_key="x"),
                "G2 gate 多一个键（必须全等，不是子集）")
    gate_tamper("g3", lambda s: s["lifecycle_gate"].pop("evidence_sha256"),
                "G3 gate 少一个键")
    gate_tamper("g4", lambda s: s["lifecycle_gate"].update(checkpoint_restore_verified=False),
                "G4 gate.checkpoint_restore_verified 被改 false")
    gate_tamper("g5", lambda s: s.update(extra_top="x"), "G5 SEAL 顶层多一个键")
    gate_tamper("g6", lambda s: s.pop("optional_binaries"), "G6 SEAL 顶层少一个键")
    gate_tamper("g7", lambda s: s["tool"].update(sha256="0" * 64),
                "G7 tool.sha256 与当前工具不符")
    gate_tamper("g8", lambda s: s["supersedes"].update(seal_sha256="1" * 64),
                "G8 supersedes 指向非序号 2 基准")
    gate_tamper("g9", lambda s: s["optional_binaries"].update(
        binary_sha256_dcu_gfx936="YES"),
        "G9 optional_binaries 值域越界（第三态）")
    gate_tamper("g10", lambda s: s.update(rehearsal=True), "G10 rehearsal=true")
    gate_tamper("g11", lambda s: s.update(sequence=2), "G11 sequence=2")
    gate_tamper("g12", lambda s: s.update(manifest_entry_count=999),
                "G12 manifest 条目数被改")


def case_d():
    print("[§14] commit 拒绝路径：拒绝必须等于零写入")

    # D1 C1 状态不符：INTENT_ONLY 直接 commit
    root = C.make_copy("d1")
    st = C.now_iso()
    C.write_prereg(root, st)
    C.write_lifecycle(root, os.path.join(os.path.dirname(root), "persist"), st)
    C.run(root, ["freeze", "--allow-remote-unverified"], crash_point="after_intent")
    txn = json.loads(open(os.path.join(root, "results", "_s5_txn_intent.jsonl"),
                          encoding="utf-8").read().splitlines()[0])["txn_id"]
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", "a" * 64,
                           "--allow-remote-unverified"])
    check(rc == 4 and "REFUSED_STATE_MISMATCH" in out,
          "D1 状态不是 AFTER_SEAL → 拒绝", out.strip().splitlines()[-1][:160])
    check(footprint(root) == before, "D1 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)

    # D2 C2/C3 外部哈希与磁盘不符
    root, txn, seal = prepare("d2")
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", "b" * 64,
                           "--allow-remote-unverified"])
    check(rc == 4 and "REFUSED_EXTERNAL_HASH_MISMATCH" in out,
          "D2 外部哈希与磁盘不符 → 拒绝", out.strip().splitlines()[-1][:160])
    check(footprint(root) == before, "D2 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)

    # D3a 朴素改写 intent 的候选值：txn_id 覆盖全部字段，篡改必须先破坏身份
    root, txn, seal = prepare("d3a")
    ipath = os.path.join(root, "results", "_s5_txn_intent.jsonl")
    rec = json.loads(open(ipath, encoding="utf-8").read().splitlines()[0])
    rec["candidate_seal_sha256"] = "c" * 64
    open(ipath, "w", encoding="utf-8").write(
        json.dumps(rec, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")) + "\n")
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4 and "REFUSED_INTENT_MALFORMED" in out,
          "D3a 改写 intent 字段 → 身份复算不符，拒绝", out.strip().splitlines()[-1][:160])
    check(footprint(root) == before, "D3a 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)

    # D3b 身份自洽的候选分叉：改字段并重算 txn_id，直击 C4
    root, txn, seal = prepare("d3b")
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location("v34_t5", C.SRC)
    m = _ilu.module_from_spec(spec)
    spec.loader.exec_module(m)
    ipath = os.path.join(root, "results", "_s5_txn_intent.jsonl")
    rec = json.loads(open(ipath, encoding="utf-8").read().splitlines()[0])
    rec["candidate_seal_sha256"] = "c" * 64
    rec["txn_id"] = m._intent_identity(rec)
    open(ipath, "w", encoding="utf-8").write(
        json.dumps(rec, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")) + "\n")
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", rec["txn_id"],
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4, "D3b 身份自洽但候选分叉 → 拒绝",
          out.strip().splitlines()[-1][:160] if out.strip() else "")
    check("REFUSED_SEAL_INTENT_DIVERGED" in out or "REFUSED_INTENT" in out,
          "D3b 拒绝理由指向意图/候选分叉", out.strip().splitlines()[-1][:160]
          if out.strip() else "")
    check(footprint(root) == before, "D3b 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)

    # D4 C7 绑定记录候选与磁盘不符：手改绑定行
    root, txn, seal = prepare("d4")
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    bpath = os.path.join(root, "results", "_s5_txn_binding.jsonl")
    brec = json.loads(open(bpath, encoding="utf-8").read().splitlines()[0])
    brec["candidate_seal_sha256"] = "d" * 64
    open(bpath, "w", encoding="utf-8").write(
        json.dumps(brec, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")) + "\n")
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4, "D4 绑定候选与磁盘不符 → 拒绝", out.strip().splitlines()[-1][:160])
    check(footprint(root) == before, "D4 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)

    # D5 C1 前置：SEAL 已被删除（磁盘事实缺失）
    root, txn, seal = prepare("d5")
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    os.remove(seal_path(root))
    before = footprint(root)
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4, "D5 SEAL 缺失 → 拒绝", out.strip().splitlines()[-1][:160])
    check(footprint(root) == before, "D5 零写入")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def main():
    case_g()
    case_d()
    print("\n合计 %d 项断言，FAIL %d" % (N[0], len(FAILS)))
    if FAILS:
        for name in FAILS:
            print("  failed: %s" % (name,))
        return 1
    print("T5 ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())