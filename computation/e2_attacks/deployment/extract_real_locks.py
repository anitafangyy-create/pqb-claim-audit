"""E2/A7 前置：从原始交易里抽取真实 PQB 锁脚本（scriptPubKey）。

不依赖任何第三方库，不联网。输入为 explorer 的测试夹具原始交易 hex，
输出为每个 4696 字节 PQB 锁的独立文件 + 一份索引 JSON。

判据（结构指纹，非猜测）：
  - 输出脚本长度恰为 4696（published v1 的 script 长度）
  - 首字节 0x74（OP_DEPTH）、后随 0x01 0x3e（push 62）、0x88（OP_EQUALVERIFY）
  - 尾字节 0xae（OP_CHECKMULTISIG 家族收尾）
命中即落盘，并记录所在交易、输出序号、金额、脚本 sha256。
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

LOCK_LEN = 4696
HEAD = bytes.fromhex("74013e88")


def varint(b: bytes, i: int) -> tuple[int, int]:
    x = b[i]
    if x < 0xfd:
        return x, i + 1
    if x == 0xfd:
        return int.from_bytes(b[i + 1 : i + 3], "little"), i + 3
    if x == 0xfe:
        return int.from_bytes(b[i + 1 : i + 5], "little"), i + 5
    return int.from_bytes(b[i + 1 : i + 9], "little"), i + 9


def parse_tx(raw: bytes) -> list[tuple[int, bytes]]:
    """返回 [(amount_sat, scriptPubKey)]。兼容 segwit。"""
    i = 4
    if raw[4] == 0x00 and raw[5] == 0x01:
        i = 6
    n_in, i = varint(raw, i)
    for _ in range(n_in):
        i += 36
        sl, i = varint(raw, i)
        i += sl + 4
    n_out, i = varint(raw, i)
    outs = []
    for _ in range(n_out):
        amt = int.from_bytes(raw[i : i + 8], "little")
        i += 8
        sl, i = varint(raw, i)
        outs.append((amt, raw[i : i + sl]))
        i += sl
    return outs


def txid(raw: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def looks_like_pqb(spk: bytes) -> bool:
    return len(spk) == LOCK_LEN and spk.startswith(HEAD) and spk.endswith(b"\xae")


def main(fixtures: str, outdir: str) -> None:
    src = Path(fixtures)
    dst = Path(outdir)
    dst.mkdir(parents=True, exist_ok=True)
    index = []
    for f in sorted(src.glob("*.hex")):
        if f.stem.startswith("pqb-lock"):
            # 裸脚本文件：直接按脚本处理
            spk = bytes.fromhex(f.read_text().strip())
            if looks_like_pqb(spk):
                sha = hashlib.sha256(spk).hexdigest()
                (dst / f"lock-{sha[:16]}.hex").write_text(spk.hex())
                index.append({"source": f.name, "txid": None, "vout": None,
                              "amount_sat": None, "script_sha256": sha,
                              "bytes": len(spk)})
            continue
        raw = bytes.fromhex(f.read_text().strip())
        try:
            outs = parse_tx(raw)
        except Exception:
            continue
        for vout, (amt, spk) in enumerate(outs):
            if looks_like_pqb(spk):
                sha = hashlib.sha256(spk).hexdigest()
                (dst / f"lock-{sha[:16]}.hex").write_text(spk.hex())
                index.append({"source": f.name, "txid": txid(raw), "vout": vout,
                              "amount_sat": amt, "script_sha256": sha,
                              "bytes": len(spk)})
    (dst / "index.json").write_text(json.dumps(index, indent=2))
    for r in index:
        print(f"{r['bytes']}B {r['script_sha256'][:16]} tx={str(r['txid'])[:16]} "
              f"vout={r['vout']} amt={r['amount_sat']} src={r['source'][:40]}")


if __name__ == "__main__":
    import sys

    main(sys.argv[1], sys.argv[2])
