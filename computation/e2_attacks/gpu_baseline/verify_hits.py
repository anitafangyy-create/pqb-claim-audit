"""E2.0 — GPU 命中回验（不信任 GPU 自报）。

对 gate_scan 的 dump 逐条重算：msg = 0x02 || nonce(LE,8B) || salt(24B)，
SHA-256 一次，要求输出前 3 字节 == 30 1D 02，且与 GPU 回传的 digest 完全一致。
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

SALT = ("PQB-E1-E2-baseline-2026").encode()[:22] + bytes(24 - 22)
HIT = re.compile(r"HIT (\d+) ([0-9a-f]{64})")
GATE = b"\x30\x1d\x02"


def main(path: str) -> None:
    lines = Path(path).read_text().splitlines()
    rows = []
    for line in lines:
        m = HIT.match(line)
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    bad = 0
    for nonce, gpu_hex in rows:
        msg = b"\x02" + nonce.to_bytes(8, "little") + SALT
        d = hashlib.sha256(msg).hexdigest()
        if d != gpu_hex or bytes.fromhex(d)[:3] != GATE:
            bad += 1
            if bad <= 5:
                print("MISMATCH", nonce, gpu_hex, d)
    print(f"verified {len(rows)} hits, mismatches = {bad}")
    if bad:
        sys.exit(1)
    # 顺带给出这批命中的非零字节分布，确认没有退化
    first = [int(h[:2], 16) for _, h in rows]
    print(f"first-byte check: all 0x30 = {all(b == 0x30 for b in first)}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "gate_hits.txt")
