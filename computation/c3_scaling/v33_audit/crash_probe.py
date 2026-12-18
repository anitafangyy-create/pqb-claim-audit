#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""crash_probe.py — 崩溃注入探针（只在测试副本内使用）

按环境变量在指定写入点之后立刻 SIGKILL 自己，用来观察"写到一半被打断"时
磁盘上留下什么残局、下一次运行能否识别。

用法（由 crash.py 调用，不要手工当作正式操作）：

    S5_TOOL=<绝对路径>/s5_freeze_v3_3.py \
    S5_CRASH_POINT=after_manifest \
    python3 crash_probe.py freeze --root <副本> --allow-remote-unverified

可用注入点：after_intent / after_manifest / after_seal / after_anchor /
after_terminal。未识别的注入点直接退出 90，避免"以为注入了其实没注入"。
"""

import importlib.util
import os
import signal
import sys

TOOL = os.environ["S5_TOOL"]
POINT = os.environ["S5_CRASH_POINT"]

spec = importlib.util.spec_from_file_location("v33_probe", TOOL)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def die():
    sys.stdout.flush()
    sys.stderr.flush()
    os.kill(os.getpid(), signal.SIGKILL)


_publish = m.publish_atomic


def publish_atomic(res_fd, tmp_name, final_name, data, lock):
    _publish(res_fd, tmp_name, final_name, data, lock)
    if POINT == "after_manifest" and final_name == m.MANIFEST_NAME:
        die()
    if POINT == "after_seal" and final_name == m.SEAL_NAME:
        die()


_append_intent = m.append_intent


def append_intent(res_fd, rec, lock):
    _append_intent(res_fd, rec, lock)
    if POINT == "after_intent":
        die()


_append_anchor = m.append_anchor_line


def append_anchor_line(res_fd, line, lock):
    _append_anchor(res_fd, line, lock)
    if POINT == "after_anchor":
        die()


_append_terminal = m.append_terminal


def append_terminal(res_fd, rec, lock):
    _append_terminal(res_fd, rec, lock)
    if POINT == "after_terminal":
        die()


m.publish_atomic = publish_atomic
m.append_intent = append_intent
m.append_anchor_line = append_anchor_line
m.append_terminal = append_terminal

if POINT not in ("after_intent", "after_manifest", "after_seal",
                 "after_anchor", "after_terminal"):
    sys.stderr.write("unknown crash point %r\n" % (POINT,))
    sys.exit(90)

sys.exit(m.main(sys.argv[1:]))