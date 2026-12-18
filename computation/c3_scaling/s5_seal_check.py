#!/usr/bin/env python3
"""s5_seal_check.py — 执行前 / 分析前的冻结链校验（只读，不写任何文件）

用途：
  1. 正式 GPU 运行**启动前**跑一次，确认将执行的正是被冻结的那套代码与参数；
  2. 分析前由 s5_analyze.py 内联再校验一次（同一函数，不允许两套实现）。

校验内容见 s5_equiv_lib.verify_seal：
  seal.prereg_sha256 == sha256(prereg)；seal.manifest_sha256 == sha256(manifest)；
  manifest 逐文件 sha256 一致；manifest 不含自身与 SEAL（无循环）。

用法:
  python3 s5_seal_check.py                     # 默认三个路径
  python3 s5_seal_check.py --prereg p --manifest m --seal s
退出码：0 通过；4 不一致（必须停止执行）。
"""
import json
import sys

import s5_equiv_lib as L


def _get(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def main():
    prereg = _get("--prereg", "results/s5_prereg.json")
    manifest = _get("--manifest", "results/s5_freeze_manifest.sha256")
    seal = _get("--seal", "results/s5_SEAL.json")
    rec = L.verify_seal(prereg, manifest, seal)
    print(json.dumps({"ok": rec["ok"], "reasons": rec["reasons"],
                      "details": rec["details"]}, indent=2, ensure_ascii=False))
    if not rec["ok"]:
        print("SEAL_CHECK: FAIL — 停止，不得执行也不得出结论")
        return 4
    print("SEAL_CHECK: PASS — 冻结链完整，可继续")
    return 0


if __name__ == "__main__":
    sys.exit(main())