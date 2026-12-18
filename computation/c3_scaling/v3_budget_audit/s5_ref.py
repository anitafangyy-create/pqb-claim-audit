#!/usr/bin/env python3
"""S5 v3 扫描谓词的独立 CPU 参考实现（仅用于小规模夹具核对）。

构造与设备端 scan_wave_v2 一致：
  msg[0]    = 0x02
  msg[1..8] = nonce 的小端 8 字节
  msg[9..30]= salt[0..21]
  msg[31]   = variant
每次取 SHA-256(msg) 的前 nbytes 字节与 target 比较；同一 nonce 上按 variant 升序，
命中首个即 break（与 kernel 的 "首次命中" 语义一致）。
"""
import hashlib


def digest(nonce: int, salt: bytes, variant: int) -> bytes:
    msg = bytes([0x02]) + nonce.to_bytes(8, "little") + salt + bytes([variant])
    assert len(msg) == 32
    return hashlib.sha256(msg).digest()


def scan(salt_hex: str, target_hex: str, m: int, start: int, n: int):
    """返回 [(nonce, variant), ...]，按 nonce 升序。"""
    salt = bytes.fromhex(salt_hex)
    target = bytes.fromhex(target_hex)
    assert len(salt) == 22, len(salt)
    out = []
    for nonce in range(start, start + n):
        for v in range(m):
            if digest(nonce, salt, v)[: len(target)] == target:
                out.append((nonce, v))
                break
    return out


if __name__ == "__main__":
    import json
    import sys

    cfg = json.loads(sys.argv[1])
    hits = scan(cfg["salt_hex"], cfg["target_hex"], cfg["m"], cfg["start"], cfg["n_batches"])
    print(json.dumps({"hits": hits, "count": len(hits)}))