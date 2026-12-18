#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_full.py — 端到端合成全链（E1–E4）

E1  freeze → bind-seal → commit 全链走通，终态/锚定行/status 三层一致
E2  INTENT_ONLY 残局 → abandon 走通，归档目录与 ABANDONED 终态齐备
E3  AFTER_MANIFEST 残局 → abandon 走通，manifest 移入归档且 sha 保持
E4  已提交目录上重复 freeze / 重复 commit 均被拒（幂等边界）

全部在临时副本内进行；源 c3_scaling/results/ 与序号 2 链只读。
"""

import json
import os
import shutil
import sys

import e2e_common as C

FAILS = []
DEFECTS = []
CHECKS = [0]


def check(cond, name, detail=""):
    CHECKS[0] += 1
    if cond:
        print("  PASS  %s" % (name,))
    else:
        print("  FAIL  %s%s" % (name, ("  | " + detail) if detail else ""))
        FAILS.append(name)


def defect(name, detail):
    CHECKS[0] += 1
    print("  DEFECT  %s%s" % (name, ("  | " + detail) if detail else ""))
    DEFECTS.append(name)


def fingerprint(root):
    """目录里所有"状态承载文件"的字节哈希，用来判断被拒操作是否改动了磁盘。"""
    import hashlib
    out = {}
    res = os.path.join(root, "results")
    for name in ("_s5_txn_intent.jsonl", "_s5_txn_terminal.jsonl",
                 "_s5_txn_binding.jsonl", "S5 SEAL 锚定记录.jsonl",
                 "s5_freeze_manifest_v3.sha256", "s5_SEAL_v3.json"):
        path = os.path.join(res, name)
        out[name] = (hashlib.sha256(open(path, "rb").read()).hexdigest()
                     if os.path.exists(path) else None)
    return out


def new_case(name):
    root = C.make_copy(name)
    stamp = C.now_iso()
    C.write_prereg(root, stamp)
    persist = os.path.join(os.path.dirname(root), "persist")
    C.write_lifecycle(root, persist, stamp)
    return root


def status_of(root):
    rc, out = C.run(root, ["status"])
    return rc, out


def line(out, label):
    return C.field(out, label)


def anchor_line(root):
    path = os.path.join(root, "results", "S5 SEAL 锚定记录.jsonl")
    with open(path, "rb") as fh:
        raw = fh.read()
    return [json.loads(x) for x in raw.decode("utf-8").splitlines() if x.strip()], raw


def txn_from_disk(root):
    path = os.path.join(root, "results", "_s5_txn_intent.jsonl")
    recs = [json.loads(x) for x in open(path, encoding="utf-8").read().splitlines() if x.strip()]
    return recs[-1]["txn_id"]


def case_e1():
    print("[E1] freeze → bind-seal → commit 全链")
    root = new_case("e1")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    check(rc == 0, "freeze 退出 0", out[-600:])
    txn, seal = C.txn_of(out), C.seal_of(out)
    check(len(txn) == 64 and len(seal) == 64, "freeze 打印 64 位 txn/SEAL", "%r %r" % (txn, seal))

    rc, out = status_of(root)
    check("active_state=AFTER_SEAL" in out, "freeze 后状态 AFTER_SEAL", out[-400:])
    check("[integrity] NO_ANCHOR_RECORD" in out,
          "freeze 后单独报告 NO_ANCHOR_RECORD（不冒充 OK）", out[-300:])

    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4, "未绑定候选时 commit 被拒（4）", out[-400:])
    check("没有候选 SEAL 绑定记录" in out, "拒绝理由指向缺绑定", out[-300:])

    rc, out = C.run(root, ["bind-seal", "--txn-id", txn,
                           "--candidate-seal-sha256", seal])
    check(rc == 0, "bind-seal 退出 0", out[-400:])

    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 0, "commit 退出 0", out[-600:])

    rc, out = status_of(root)
    check(rc == 0, "提交后 status 退出 0", out[-400:])
    check("directory=CLEAN" in out and "active_state=NONE" in out,
          "提交后目录 CLEAN/NONE", line(out, "presence"))
    check("committed=YES" in out, "status 单列 committed=YES", line(out, "presence"))
    check("last=ANCHORED records=1" in out, "终态恰 1 条且为 ANCHORED", line(out, "terminal"))
    check("[integrity] OK" in out, "提交后完整性 OK", out[-400:])

    anchors, _ = anchor_line(root)
    check(len(anchors) == 1 and anchors[0]["sequence"] == 3, "锚定日志恰 1 行 seq3")
    with open(os.path.join(root, "results", "s5_SEAL_v3.json"), "rb") as fh:
        seal_json = json.loads(fh.read().decode("utf-8"))
    check(anchors[0]["frozen_at_utc"] == seal_json["frozen_at_utc"],
          "锚定行 frozen_at 取自 SEAL，不是写入时刻",
          "%r vs %r" % (anchors[0]["frozen_at_utc"], seal_json["frozen_at_utc"]))
    check(anchors[0]["seal_sha256"] == seal, "锚定行哈希等于外部核对的那个 SEAL")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_e2():
    print("[E2] INTENT_ONLY 残局 → abandon")
    root = new_case("e2")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"],
                    crash_point="after_intent")
    check(rc == -9, "崩溃探针被 SIGKILL（rc=-9）", "rc=%r" % (rc,))
    txn = C.txn_of(out)
    txn = txn_from_disk(root)
    rc, out = status_of(root)
    check("active_state=INTENT_ONLY" in out, "残局被识别为 INTENT_ONLY", line(out, "presence"))

    rc, out = C.run(root, ["abandon", "--txn-id", txn,
                           "--allow-remote-unverified"])
    check(rc == 0, "abandon 退出 0", out[-600:])
    rc, out = status_of(root)
    check("last=ABANDONED" in out, "终态为 ABANDONED", line(out, "terminal"))
    check("directory=CLEAN" in out, "放弃后目录 CLEAN", line(out, "presence"))
    arch = os.path.join(root, "results", "_abandoned_seq3", txn)
    check(os.path.isfile(os.path.join(arch, "_prepared.json")),
          "归档目录含 _prepared.json")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_e3():
    print("[E3] AFTER_MANIFEST 残局 → abandon，manifest 迁入归档")
    root = new_case("e3")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"],
                    crash_point="after_manifest")
    check(rc == -9, "崩溃探针被 SIGKILL（rc=-9）", "rc=%r" % (rc,))
    txn = C.txn_of(out)
    txn = txn_from_disk(root)
    rc, out = status_of(root)
    check("active_state=AFTER_MANIFEST" in out,
          "残局被识别为 AFTER_MANIFEST", line(out, "presence"))
    manifest = os.path.join(root, "results", "s5_freeze_manifest_v3.sha256")
    with open(manifest, "rb") as fh:
        before = fh.read()

    rc, out = C.run(root, ["abandon", "--txn-id", txn,
                           "--allow-remote-unverified"])
    check(rc == 0, "abandon 退出 0", out[-600:])
    arch = os.path.join(root, "results", "_abandoned_seq3", txn)
    moved = os.path.join(arch, "manifest.sha256")
    check(os.path.isfile(moved), "manifest 已移入归档")
    with open(moved, "rb") as fh:
        after = fh.read()
    check(before == after, "归档前后 manifest 字节一致")
    check(not os.path.exists(manifest), "results/ 下 manifest 已不存在")
    prepared = json.loads(open(os.path.join(arch, "_prepared.json"),
                               encoding="utf-8").read())
    check(prepared["prev_state"] == "AFTER_MANIFEST", "_prepared 记录原状态")
    rc, out = status_of(root)
    check("last=ABANDONED" in out and "[integrity] NO_ANCHOR_RECORD" in out,
          "放弃后无锚定行且状态自洽", out[-400:])
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_e4():
    """已提交目录上的重复 freeze：必须"拒绝且零写入"。

    这一档是本轮崩溃/端到端补测发现的缺陷探针，不是"已知通过"的回归守卫：
    若目录被改动，记 DEFECT 而不记 FAIL，因为现象是源码行为而非夹具写法。
    """
    print("[E4] 已提交目录上重复操作：拒绝必须等于零写入")
    root = new_case("e4")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    txn, seal = C.txn_of(out), C.seal_of(out)
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 0, "首次 commit 成功", out[-300:])
    rc, out = status_of(root)
    check("[integrity] OK" in out, "首次提交后完整性 OK", out[-300:])
    before = fingerprint(root)

    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    check(rc == 4, "已提交目录上 freeze 被拒（4）", out[-300:])
    after = fingerprint(root)
    changed = [k for k in before if before[k] != after[k]]
    rc2, out2 = status_of(root)
    clean = (not changed) and "[integrity] OK" in out2 \
        and "active_state=NONE" in out2 and "committed=YES" in out2
    if clean:
        check(True, "被拒的 freeze 未改动任何状态文件，目录仍 CLEAN/OK")
    else:
        defect("缺陷 P0-1：被拒的 freeze 改动了磁盘并破坏已完成事务的审计状态",
               "改动文件 %s；重查 status rc=%d，%s" % (changed or "无", rc2,
                                                        line(out2, "presence")))
        print("          复现：%s" % (changed or "ownership 判定变化",))
        print("          %s" % (line(out2, "integrity") or out2.strip().splitlines()[-1],))

    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc != 0, "重复 commit 被拒", out[-200:])
    rc, out = C.run(root, ["abandon", "--txn-id", txn,
                           "--allow-remote-unverified"])
    check(rc != 0, "已提交事务 abandon 被拒", out[-200:])
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_e5():
    """放弃之后重来：同一 sequence 会留下 ABANDONED + COMMITTED 两条终态。

    这条行为此前只是观察，不构成契约。写成用例是为了把它固定下来：
    如果将来要禁止"同 sequence 两条终态"，这一档必须改，改动会被看见。
    """
    print("[E5] ABANDONED 之后重新 freeze 并提交：两条终态共存须自洽")
    root = new_case("e5")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"],
                    crash_point="after_intent")
    txn1 = txn_from_disk(root)
    rc, out = C.run(root, ["abandon", "--txn-id", txn1,
                           "--allow-remote-unverified"])
    check(rc == 0, "第一次事务被放弃", out[-300:])

    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    check(rc == 0, "放弃后重新 freeze 被接受", out[-400:])
    txn2, seal2 = C.txn_of(out), C.seal_of(out)
    check(txn2 != txn1, "新事务身份与旧事务不同")
    rc, out = C.run(root, ["bind-seal", "--txn-id", txn2,
                           "--candidate-seal-sha256", seal2])
    check(rc == 0, "新事务绑定成功", out[-300:])
    rc, out = C.run(root, ["commit", "--txn-id", txn2,
                           "--expected-seal-sha256", seal2,
                           "--allow-remote-unverified"])
    check(rc == 0, "新事务提交成功", out[-400:])
    rc, out = status_of(root)
    check("last=ANCHORED records=2" in out,
          "终态日志 2 条（ABANDONED + COMMITTED）", line(out, "terminal"))
    check("[integrity] OK" in out, "两条终态共存时完整性仍 OK", out[-300:])
    check(len(anchor_line(root)[0]) == 1, "锚定日志仍恰 1 行（只有新事务锚定）")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def main():
    for fn in (case_e1, case_e2, case_e3, case_e4, case_e5):
        fn()
    print("\n合计 %d 项断言，FAIL %d，DEFECT %d" % (CHECKS[0], len(FAILS),
                                                     len(DEFECTS)))
    for name in DEFECTS:
        print("  defect: %s" % (name,))
    if FAILS or DEFECTS:
        for name in FAILS:
            print("  failed: %s" % (name,))
        return 1
    print("E2E ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())