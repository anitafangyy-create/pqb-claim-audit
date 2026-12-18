#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""C-05 静态门禁：每个非零返回点都必须带结构化标签。

规则
----
1. 扫描 `return <n>;`，n ∈ {2,3,4,5,6,9}（0/1 与普通返回不在范围内）。
2. 判定"带标签"：该行本身或紧邻前 6 行内出现 `REFUSED_`；或该行位于
   WHITELIST 指定的"已达标签的次生返回"位置。
3. `return bad_args();` 视为带 `REFUSED_BAD_ARGS`（由其函数体打印），单独统计。
4. 白名单必须给出理由，且只能是"前一行已打印 REFUSED_"这类结构性豁免；
   不接受"暂不修"作为理由。

用法
----
    python3 return_tag_check.py s5_budget_v3.cu [--verbose]
    python3 return_tag_check.py --selftest
退出码：0 全部覆盖 / 自检通过；1 存在未覆盖的返回点 / 自检失败；2 参数错误。
"""
import io
import re
import sys

TARGET_CODES = {"2", "3", "4", "5", "6", "9"}

# 结构性豁免：(文件内唯一子串, 理由)。仅在"上一行已由统一出口打印标签"时成立。
WHITELIST = []

# 标签窗口：CAP 拒收后需要「复位 phase → 写 idle 检查点 → 返回 5」三步，
# 标签打印与 return 之间因此可能隔到 5 行，仍属同一次拒绝。
WINDOW = 6


def scan_text(text, whitelist=None):
    """返回 (covered, bad_args, uncovered[(line_no, code, text)])。"""
    wl = WHITELIST if whitelist is None else whitelist
    lines = text.split("\n")
    uncovered = []
    covered = 0
    bad_args = 0
    for i, line in enumerate(lines):
        if "return bad_args();" in line:
            bad_args += 1
            covered += 1
            continue
        m = re.search(r"\breturn\s+(\d+);", line)
        if not m or m.group(1) not in TARGET_CODES:
            continue
        ctx = "\n".join(lines[max(0, i - WINDOW):i + 1])
        if "REFUSED_" in ctx:
            covered += 1
            continue
        if any(w[0] in ctx for w in wl):
            covered += 1
            continue
        uncovered.append((i + 1, m.group(1), line.strip()))
    return covered, bad_args, uncovered


def selftest():
    """检查器自身的判定自检：门禁漏判比门禁误报危险得多。"""
    cases = [
        ("正例·标签同行", '  fprintf(stderr,"REFUSED_X\\n"); return 3;\n', 0, 1, 0),
        ("正例·标签在窗口内（前 5 行）",
         '  fprintf(stderr,"REFUSED_X\\n");\n' + "\n" * 5 + "  return 4;\n", 0, 1, 0),
        ("反例·无标签", "  int r=doit();\n  return 3;\n", 1, 0, 0),
        ("反例·标签在窗口外（前 8 行）",
         '  fprintf(stderr,"REFUSED_X\\n");\n' + "\n" * 7 + "  return 5;\n", 1, 0, 0),
        ("正例·return bad_args() 计入统一出口",
         "  if(!ok) return bad_args();\n", 0, 1, 1),
        ("反例·rc=0/1 不在范围",
         "  return 0;\n  return 1;\n", 0, 0, 0),
    ]
    ok = 0
    bad = 0
    for name, text, want_unc, want_cov, want_bad in cases:
        cov, ba, unc = scan_text(text)
        good = (len(unc) == want_unc and cov == want_cov and ba == want_bad)
        if good:
            ok += 1
            print("PASS selftest %s (covered=%d bad_args=%d uncovered=%d)"
                  % (name, cov, ba, len(unc)))
        else:
            bad += 1
            print("FAIL selftest %s 期望 covered=%d bad_args=%d uncovered=%d，"
                  "实际 covered=%d bad_args=%d uncovered=%d"
                  % (name, want_cov, want_bad, want_unc, cov, ba, len(unc)))
    print("SELFTEST RESULT: %d PASS / %d FAIL" % (ok, bad))
    return 0 if bad == 0 else 1


def main(argv):
    if "--selftest" in argv:
        return selftest()
    if len(argv) < 2:
        print("usage: return_tag_check.py <file.cu> [--verbose] | --selftest", file=sys.stderr)
        return 2
    path = argv[1]
    verbose = "--verbose" in argv
    text = io.open(path, encoding="utf-8").read()
    lines = text.split("\n")

    covered, bad_args, uncovered = scan_text(text)

    print("file=%s" % path)
    print("lines=%d" % len(lines))
    print("covered_nonzero_returns=%d (其中 return bad_args() = %d)" % (covered, bad_args))
    print("uncovered_nonzero_returns=%d" % len(uncovered))
    if uncovered:
        for ln, code, txt in uncovered:
            print("  L%d rc=%s  %s" % (ln, code, txt[:120]))
    if verbose:
        tags = sorted(set(re.findall(r"REFUSED_[A-Z_]+", text)))
        print("distinct_tags=%d" % len(tags))
        for t in tags:
            print("  ", t)
    return 0 if not uncovered else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))