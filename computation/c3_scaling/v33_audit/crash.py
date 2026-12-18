#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""crash.py — 真实崩溃注入（C1–C3）：每个写入点被 SIGKILL 后，残局必须可识别、
可续做，且续做不得重复写入。

C1  freeze 在 SEAL 发布后被杀        → AFTER_SEAL → bind + commit 走通
C2  commit 在锚定行写入后被杀        → AFTER_ANCHOR → 重跑 commit 走通，锚定行不重复
C3  commit 在终态写入后被杀          → CLEAN/ANCHORED，终态恰 1 条，无重复提交

after_intent / after_manifest 两个点的崩溃与 abandon 已由 e2e_full.py 的
E2 / E3 覆盖，这里不重复。
"""

import json
import os
import shutil
import sys

import e2e_common as C

FAILS = []
DEFECTS = []
N = [0]


def check(cond, name, detail=""):
    N[0] += 1
    if cond:
        print("  PASS  %s" % (name,))
    else:
        print("  FAIL  %s%s" % (name, ("  | " + detail) if detail else ""))
        FAILS.append(name)


def defect(name, detail=""):
    N[0] += 1
    print("  DEFECT  %s%s" % (name, ("  | " + detail) if detail else ""))
    DEFECTS.append(name)


def base(name):
    root = C.make_copy(name)
    st = C.now_iso()
    C.write_prereg(root, st)
    C.write_lifecycle(root, os.path.join(os.path.dirname(root), "persist"), st)
    return root


def anchor_rows(root):
    path = os.path.join(root, "results", "S5 SEAL 锚定记录.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(x) for x in
            open(path, encoding="utf-8").read().splitlines() if x.strip()]


def terminal_rows(root):
    path = os.path.join(root, "results", "_s5_txn_terminal.jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(x) for x in
            open(path, encoding="utf-8").read().splitlines() if x.strip()]


def status(root):
    return C.run(root, ["status"])


def case_c1():
    print("[C1] freeze 在 SEAL 发布后被杀")
    root = base("c1")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"],
                    crash_point="after_seal")
    check(rc == -9, "SIGKILL 生效（rc=-9）", "rc=%r" % (rc,))
    sealp = os.path.join(root, "results", "s5_SEAL_v3.json")
    check(os.path.isfile(sealp), "SEAL 已落盘")
    import hashlib
    seal = hashlib.sha256(open(sealp, "rb").read()).hexdigest()
    rc, out = status(root)
    check("active_state=AFTER_SEAL" in out, "残局被识别为 AFTER_SEAL",
          C.field(out, "presence"))
    check("[integrity] NO_ANCHOR_RECORD" in out, "尚未锚定，未被误报为 OK")
    txn = json.loads(open(os.path.join(root, "results",
                                       "_s5_txn_intent.jsonl"),
                          encoding="utf-8").read().splitlines()[0])["txn_id"]

    rc, out = C.run(root, ["bind-seal", "--txn-id", txn,
                           "--candidate-seal-sha256", seal])
    check(rc == 0, "续做 bind-seal 成功", out[-300:])
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 0, "续做 commit 成功", out[-400:])
    rc, out = status(root)
    check("[integrity] OK" in out and "committed=YES" in out,
          "续做后目录 CLEAN/OK", out[-300:])
    check(len(anchor_rows(root)) == 1, "锚定日志恰 1 行")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_c2():
    print("[C2] commit 在锚定行写入后被杀")
    root = base("c2")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    txn, seal = C.txn_of(out), C.seal_of(out)
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"],
                    crash_point="after_anchor")
    check(rc == -9, "SIGKILL 生效（rc=-9）", "rc=%r" % (rc,))
    check(len(anchor_rows(root)) == 1, "锚定行已写 1 行")
    check(terminal_rows(root) == [], "终态尚未写入")
    rc, out = status(root)
    check("active_state=AFTER_ANCHOR" in out, "残局被识别为 AFTER_ANCHOR",
          C.field(out, "presence"))
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 0, "重跑 commit 成功（不要求重新 bind）", out[-400:])
    check(len(anchor_rows(root)) == 1, "锚定行未被重复追加")
    kinds = [r["kind"] for r in terminal_rows(root)]
    check(kinds == ["COMMITTED"], "终态恰 1 条 COMMITTED", str(kinds))
    rc, out = status(root)
    check("[integrity] OK" in out, "续做后完整性 OK", out[-300:])
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def case_c3():
    print("[C3] commit 在终态写入后被杀")
    root = base("c3")
    rc, out = C.run(root, ["freeze", "--allow-remote-unverified"])
    txn, seal = C.txn_of(out), C.seal_of(out)
    C.run(root, ["bind-seal", "--txn-id", txn, "--candidate-seal-sha256", seal])
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"],
                    crash_point="after_terminal")
    check(rc == -9, "SIGKILL 生效（rc=-9）", "rc=%r" % (rc,))
    rc, out = status(root)
    check("active_state=NONE" in out and "committed=YES" in out,
          "残局已处于已完成状态，无需续做", C.field(out, "presence"))
    check("[integrity] OK" in out, "崩溃点之后的目录仍自洽", out[-300:])
    rc, out = C.run(root, ["commit", "--txn-id", txn,
                           "--expected-seal-sha256", seal,
                           "--allow-remote-unverified"])
    check(rc == 4, "再次 commit 被拒（已有终态）", out[-300:])
    check(len(terminal_rows(root)) == 1, "终态未被重复追加")
    shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def main():
    for fn in (case_c1, case_c2, case_c3):
        fn()
    print("\n合计 %d 项断言，FAIL %d，DEFECT %d" % (N[0], len(FAILS), len(DEFECTS)))
    if FAILS or DEFECTS:
        return 1
    print("CRASH ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())