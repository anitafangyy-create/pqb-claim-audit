#!/usr/bin/env python3
"""生成夹具：小 k 保证有已知命中，并预先用参考实现验证命中集合。

fixtures.json 写的是"具体 salt/target/区间对应的已知命中"，不是"期望这里应该有命中"。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s5_ref  # noqa: E402

K = 8
M = 4
NBYTES = 1
TARGET = "00"          # 首字节 0x00，单 variant 命中率 2^-8
NBATCH = 256           # 4 段 × 64
SEG = 64
WAVE = 64

CANDIDATE_SALTS = [
    "50514243533542323830000000000000000000000000",
    "50514243533542323830000000000000000000000001",
    "50514243533542323830000000000000000000000002",
    "5051424353354232383000000000000000000000000a",
    "4142434445464748494a0000000000000000000000",
    "4142434445464748494a0000000000000000000001",
    "000102030405060708090a0b0c0d0e0f10111213",
    "000102030405060708090a0b0c0d0e0f10111214",
]


def pick():
    for salt in CANDIDATE_SALTS:
        hits = s5_ref.scan(salt, TARGET, M, 0, NBATCH)
        if not (3 <= len(hits) <= 12):
            continue
        first_half = [h for h in hits if h[0] < SEG]
        last_half = [h for h in hits if h[0] >= NBATCH - SEG]
        if first_half and last_half:
            return salt, hits
    raise SystemExit("no candidate salt yields the required spread; extend CANDIDATE_SALTS")


def main():
    salt, hits = pick()
    cfg = {
        "k": K,
        "m": M,
        "nbytes": NBYTES,
        "target_hex": TARGET,
        "salt_hex": salt,
        "n_batches": NBATCH,
        "seg_len": SEG,
        "wave": WAVE,
        "cap": 64,
        "expected_hits": hits,
        "expected_count": len(hits),
        "verified_by": "s5_ref.py (CPU reference, same 32-byte message construction)",
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(json.dumps({"fixture": path, "count": len(hits), "hits": hits}))


if __name__ == "__main__":
    main()