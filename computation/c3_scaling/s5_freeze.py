#!/usr/bin/env python3
"""s5_freeze.py — 生成冻结清单与冻结链锚点（manifest + SEAL）

顺序：prereg（由 s5_prereg_final.py 生成）→ manifest → SEAL。

避免循环哈希的结构：
  manifest  列出被冻结文件的 sha256，**不含 manifest 自身，也不含 SEAL**；
  SEAL      记录 prereg 与 manifest 的 sha256、冻结序列号、冻结时间；
  SEAL 不被任何文件记录 → 链条有终点。
因此「manifest 的哈希」只存在于 SEAL 中，「SEAL 的哈希」不存在于任何文件中。
若需 SEAL 自身的时间证据，应另存可信时间戳或远程提交记录（哈希不能自证时间）。

用法:
  python3 s5_freeze.py            # 首次冻结；已存在则拒绝
  python3 s5_freeze.py --force    # 显式重建（会作废旧链，仅在设计变更时使用）
输出:
  results/s5_freeze_manifest.sha256
  results/s5_SEAL.json
"""
import json
import os
import sys
from datetime import datetime, timezone

import s5_equiv_lib as L

PREREG = "results/s5_prereg.json"
MANIFEST = "results/s5_freeze_manifest.sha256"
SEAL = "results/s5_SEAL.json"
SEQUENCE = 2

FILES = [
    # 源码与脚本
    "s5_budget.cu",
    "s4_cpu_verify.c",
    "s5_equiv_lib.py",
    "s5_power_equiv.py",
    "s5_analyze.py",
    "s5_analyze_selftest.py",
    "s5_seal_check.py",
    "s5_verify_windows.py",
    "s5_smoke.sh",
    "s5_prereg_final.py",
    "s5_freeze.py",
    "s5_binom_check.py",
    "s5_sampler_bias.py",
    "s1_s5_params_v1.3.json",
    # 冻结参数与校准输出
    "results/s5_prereg.json",
    "results/s5_power_equiv.json",
    "results/s5_binom_vs_poisson.json",
    "results/s5_sampler_bias.json",
    "results/s5_code_hashes.json",
    # 审计与证据
    "results/S5 预注册审计日志.md",
    "results/s5_smoke_k16.json",
    "results/s5_smoke_k16.cpu.json",
    "results/s5_smoke_k40_frozenTgt_lambda3.json",
    "results/s5_smoke_k40_frozenTgt_lambda3.windows.json",
    "results/s5_smoke_full.log",
    "results/s5_smoke_k40_frozenTgt_lambda3.salt_unrecorded.json",
]

FORBIDDEN = ("s5_freeze_manifest.sha256", "s5_SEAL.json")


def main():
    force = "--force" in sys.argv[1:]
    if (os.path.exists(MANIFEST) or os.path.exists(SEAL)) and not force:
        print("REFUSED: 冻结链已存在（manifest 或 SEAL）。重建必须显式加 --force 并说明原因。")
        return 2

    missing = [f for f in FILES if not os.path.exists(f)]
    if missing:
        print("REFUSED: 冻结清单中的文件缺失 →", missing)
        return 2
    for f in FILES:
        if os.path.basename(f) in FORBIDDEN:
            print("REFUSED: 清单不得包含自身或 SEAL →", f)
            return 2

    # ---- manifest ----
    lines = []
    for f in FILES:
        lines.append(f"{L.sha256_file(f)}  {f}")
    with open(MANIFEST, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    # ---- SEAL ----
    seal = {
        "schema": "PQB-C3-S5-SEAL/1.0",
        "sequence": SEQUENCE,
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "frozen_at_local": datetime.now().astimezone().isoformat(timespec="seconds"),
        "prereg": PREREG,
        "prereg_sha256": L.sha256_file(PREREG),
        "manifest": MANIFEST,
        "manifest_sha256": L.sha256_file(MANIFEST),
        "manifest_entries": len(FILES),
        "statement": (
            "本 SEAL 绑定 prereg 与 manifest。执行前与分析前都必须重算两者哈希并与本文件比对；"
            "任一不符即停止，不得执行、不得出结论。"
        ),
        "circularity": (
            "manifest 不含本文件，故 manifest 哈希可写入本文件而不成环；"
            "本文件不被任何被冻结文件记录，链条有终点。"
        ),
        "time_limit": (
            "哈希只证明内容未变，不证明文件在某一时刻之前生成。"
            "需要时间证据时，另行留存可信时间戳或远程提交记录。"
        ),
        "supersedes": "",
    }
    if os.path.exists(SEAL):
        old = json.load(open(SEAL))
        seal["supersedes"] = {"sequence": old.get("sequence"),
                              "manifest_sha256": old.get("manifest_sha256"),
                              "note": "重建覆盖，旧值在此留档"}
    json.dump(seal, open(SEAL, "w", encoding="utf-8"), indent=2, ensure_ascii=False)

    print("manifest:", MANIFEST, len(FILES), "entries")
    print("  sha256:", seal["manifest_sha256"])
    print("prereg  :", seal["prereg_sha256"])
    print("seal    :", SEAL, "sequence", SEAL_SEQUENCE_LABEL, "at", seal["frozen_at_utc"])

    # 立即自校验（同一函数，与执行前/分析前一致）
    rec = L.verify_seal(PREREG, MANIFEST, SEAL)
    print("SEAL self-check:", "PASS" if rec["ok"] else ("FAIL " + str(rec["reasons"])))
    return 0 if rec["ok"] else 3


SEAL_SEQUENCE_LABEL = SEQUENCE

if __name__ == "__main__":
    sys.exit(main())