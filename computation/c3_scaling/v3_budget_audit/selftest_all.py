#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_all.py — 扫描器侧静态门禁的统一自测入口（本机可跑）。

为什么单独建这个入口，而不并进 c3_scaling/v33_audit/run_all.py：
  v33_audit/run_all.py 是"冻结工具 s5_freeze_v3_3.py"的自测批处理，它的结论用于
  freeze 工具链。把扫描器源码门禁混进去，会让一份日志同时承载两套对象的结论，
  一旦扫描器源码未同步，冻结工具的自测也会显示失败。两者必须分开归档。

覆盖范围（只含本机可判定项）：
  S-1 return_tag_check.py --selftest        检查器自身判定是否可靠（防漏判）
  S-2 return_tag_check.py <src>             源码每个非零返回点都有结构化标签
  S-3 source_order_check.py <src>           源码级顺序/结构断言（含锚点存在性 A-1）

不覆盖：编译、设备运行、文件系统异常行为。那些由 r27_c02c05_probe.sh 在设备侧给出。

用法：python3 selftest_all.py [src]
退出码：0 全部通过；1 有失败。
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SRC = os.path.abspath(os.path.join(HERE, "..", "s5_budget_v3.cu"))
TAG = os.path.join(HERE, "return_tag_check.py")
ORDER = os.path.join(HERE, "source_order_check.py")


def main(argv):
    src = argv[1] if len(argv) > 1 else (os.environ.get("S5_SCANNER_SRC") or DEFAULT_SRC)
    if not os.path.isfile(src):
        print("找不到源码：%s" % src, file=sys.stderr)
        return 2

    suite = [
        ("S-1 tag_gate_selftest", [sys.executable, TAG, "--selftest"], None),
        ("S-2 tag_gate_source", [sys.executable, TAG, src], "uncovered_nonzero_returns=0"),
        ("S-3 source_order", [sys.executable, ORDER, src], "failed=0"),
    ]

    print("src=%s" % src)
    rows = []
    for name, cmd, must_contain in suite:
        t0 = time.time()
        p = subprocess.run(cmd, capture_output=True, text=True)
        out = (p.stdout or "") + (p.stderr or "")
        dt = round(time.time() - t0, 2)
        ok = (p.returncode == 0)
        if ok and must_contain is not None:
            ok = must_contain in out
        tail = [ln for ln in out.strip().splitlines() if ln.strip()]
        last = tail[-1] if tail else ""
        rows.append((name, ok, p.returncode, dt, last))
        print("%-24s %s rc=%d %5.2fs  %s"
              % (name, "PASS" if ok else "FAIL", p.returncode, dt, last[:90]))

    bad = [r for r in rows if not r[1]]
    print()
    print("SUITE %d，失败 %d" % (len(rows), len(bad)))
    for r in bad:
        print("  %s: rc=%d %s" % (r[0], r[2], r[4]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))