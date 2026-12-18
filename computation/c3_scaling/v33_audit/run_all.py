#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_all.py — 一次性跑完 v3.3 冻结工具的全部合成验证

运行：python3 run_all.py
产物：同目录 logs/ 下每个脚本一份 .log，末尾打印汇总表。
退出码：0 全部通过；1 有失败。

这只是一次批量执行的入口，不代表实现通过。所有夹具都在临时目录里造根，
不写项目 results/，也不执行真实 freeze/bind-seal/commit/abandon。
"""

import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
C3 = os.path.dirname(HERE)
LOGS = os.path.join(HERE, "logs")
TOOL = os.environ.get("S5_TOOL_SRC") or os.path.join(C3, "s5_freeze_v3_3.py")
SELFTEST = os.path.join(os.path.dirname(TOOL),
                        os.path.basename(TOOL)[:-3] + "_selftest.py")

SUITE = [
    ("selftest", SELFTEST),
    ("h", os.path.join(HERE, "h.py")),
    ("e2e", os.path.join(HERE, "e2e.py")),
    ("t2", os.path.join(HERE, "t2.py")),
    ("t3", os.path.join(HERE, "t3.py")),
    ("t4", os.path.join(HERE, "t4.py")),
    ("e2e_full", os.path.join(HERE, "e2e_full.py")),
    ("crash", os.path.join(HERE, "crash.py")),
    ("t5", os.path.join(HERE, "t5.py")),
]


def main():
    os.makedirs(LOGS, exist_ok=True)
    print("工具=%s" % (TOOL,))
    rows = []
    for name, path in SUITE:
        started = time.time()
        proc = subprocess.run([sys.executable, path], capture_output=True,
                              text=True, cwd=HERE)
        out = proc.stdout + proc.stderr
        with open(os.path.join(LOGS, name + ".log"), "w", encoding="utf-8") as fh:
            fh.write(out)
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-1] if out.strip() else ""
        rows.append((name, proc.returncode, round(time.time() - started, 2), tail))
        print("%-9s rc=%d  %5.2fs  %s" % (name, proc.returncode,
                                          rows[-1][2], tail[:70]))
    # DEFECT 与 FAIL 分开报：两者都是非零退出，但含义不同——DEFECT 是
    # "源码行为与预期不符"（已定位、待审核方决定），FAIL 是夹具/断言问题。
    bad = [row for row in rows if row[1] != 0]
    print()
    print("套件 %d，非零退出 %d；日志在 %s" % (len(rows), len(bad), LOGS))
    for row in bad:
        print("  %s: %s" % (row[0], row[3]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())