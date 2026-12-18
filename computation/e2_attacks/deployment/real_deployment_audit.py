"""A7 实证：用真实主网花费交易核对 m 的几何，并量化"可恢复性过滤"的成本。

输入（均在冻结仓库内，离线）：
  - 主网花费交易 explorer/test/fixtures/main-0b2b0ea1….hex
  - 主网锁脚本 e2_attacks/deployment/real_locks/lock-94ff13a690e817e7.hex

做三件事：
  1) 把 scriptSig 拆成栈项，核对 62 项/1426 B 的发布口径；
  2) 解析其中每一份 DER 签名，取 r，用 E1.3 的 secp256k1 参考实现数恢复点，
     还原该部署逐阶段的 (points, encodings, m)；
  3) 量化 `grind.search()` 里 need_recoverable 过滤带来的额外 trial 成本，
     与发布口径 der_trials_log2 对照。

不猜测：所有概率都由 r 的精确枚举或 split share 加权得出，并写明假设。
"""
from __future__ import annotations

import collections
import json
import math
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "e1_multiplicity"))
import secp256k1_ref as S  # noqa: E402

SPEND = ROOT / "baseline/pqb_frozen/explorer/test/fixtures/main-0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757.hex"
LOCK = ROOT / "e2_attacks/deployment/real_locks/lock-94ff13a690e817e7.hex"
OUT = ROOT / "e2_attacks/deployment/results/real_deployment.json"
DER_BITS = 45.425859  # E1.1 精确枚举


def varint(b: bytes, i: int) -> tuple[int, int]:
    x = b[i]
    if x < 0xfd:
        return x, i + 1
    if x == 0xfd:
        return int.from_bytes(b[i + 1 : i + 3], "little"), i + 3
    if x == 0xfe:
        return int.from_bytes(b[i + 1 : i + 5], "little"), i + 5
    return int.from_bytes(b[i + 1 : i + 9], "little"), i + 9


def script_sig(raw: bytes) -> bytes:
    i = 4
    n, i = varint(raw, i)
    assert n == 1, n
    i += 36
    sl, i = varint(raw, i)
    return raw[i : i + sl]


def items(ss: bytes) -> list[tuple[str, bytes]]:
    """栈项：push 数据 + OP_1..OP_16 小整数（PQB 的索引项就是 OP_N）。"""
    out, j = [], 0
    while j < len(ss):
        op = ss[j]
        if op == 0:
            out.append(("num", b"")); j += 1
        elif op < 0x4c:
            out.append(("push", ss[j + 1 : j + 1 + op])); j += 1 + op
        elif op <= 0x4e:
            w = {0x4c: 1, 0x4d: 2, 0x4e: 4}[op]
            ln = int.from_bytes(ss[j + 1 : j + 1 + w], "little")
            out.append(("push", ss[j + 1 + w : j + 1 + w + ln])); j += 1 + w + ln
        elif 0x51 <= op <= 0x60:
            out.append(("num", bytes([op - 0x50]))); j += 1
        else:
            raise ValueError("unexpected opcode 0x%02x at %d" % (op, j))
    return out


def parse_der(b: bytes) -> tuple[int, int] | None:
    """解析 scriptSig 里的签名：0x30 L [DER 体] + 可选 1 字节 hashtype。"""
    if not b or b[0] != 0x30 or len(b) < 10:
        return None
    total = b[1] + 2                      # DER 体的真实长度
    if len(b) - total not in (0, 1):      # 只允许带 hashtype 后缀
        return None
    if b[2] != 0x02:
        return None
    lr = b[3]
    if lr == 0 or 4 + lr + 2 > total:
        return None
    if b[4] >= 0x80:                      # r 必须是正数
        return None
    r = int.from_bytes(b[4 : 4 + lr], "big")
    p = 4 + lr
    if b[p] != 0x02:
        return None
    ls = b[p + 1]
    if ls == 0 or p + 2 + ls > total or b[p + 2] >= 0x80:
        return None
    s = int.from_bytes(b[p + 2 : p + 2 + ls], "big")
    if p + 2 + ls != total:               # 必须正好用完 DER 体
        return None
    return r, s


def encodings_for_only33(only33: bool) -> int:
    return 1 if only33 else 3


def main() -> None:
    # ---- 1. 栈形状 ----
    ss = script_sig(bytes.fromhex(SPEND.read_text().strip()))
    it = items(ss)
    classes = collections.Counter()
    for kind, data in it:
        if kind == "num":
            classes[f"num:{data.hex() or '0'}"] += 1
        elif len(data) == 33 and data[0] in (2, 3):
            classes["pk33"] += 1
        elif len(data) == 65 and data[0] in (4, 6, 7):
            classes["pk65"] += 1
        elif len(data) == 32:
            classes["32B"] += 1
        elif len(data) == 20:
            classes["20B"] += 1
        elif parse_der(data):
            classes[f"der{len(data)}"] += 1
        else:
            classes[f"other{len(data)}"] += 1

    # ---- 2. 实体 DER 条目的 r ----
    ders = []
    for kind, data in it:
        pd = parse_der(data)
        if pd:
            r, s = pd
            ders.append({
                "len": len(data),
                "r": r,
                "s_bits": s.bit_length(),
                "points_want2": len(S.recovery_points(r, 2)),
                "points_want4": len(S.recovery_points(r, 4)),
            })

    # ---- 3. r 的精确分布（1 字节）与过滤成本 ----
    dist = {}
    for want in (2, 4):
        c = collections.Counter(len(S.recovery_points(r, want)) for r in range(1, 128))
        dist[f"want{want}"] = {str(k): v for k, v in sorted(c.items())}

    # 加权：DER 命中里 1 字节 r 的份额约 1/24（24 种等权切分），其余按随机 r 处理（死率 1/4）
    dead_1byte = dist["want4"]["0"] / 127
    share_1byte = 1 / 24
    dead_w = share_1byte * dead_1byte + (1 - share_1byte) * 0.25
    filter_bits = -math.log2(1 - dead_w)

    stages = 3  # v1: der_only 默认 False → 三个阶段都 require recoverable
    # 三阶段是"顺序搜索、工作量相加"，不是概率相乘：log2(3) + 单阶段比特
    total_bits = DER_BITS + math.log2(stages) + filter_bits
    published = 47.198

    OUT.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "spend_tx": SPEND.stem,
        "lock_sha256": __import__("hashlib").sha256(bytes.fromhex(LOCK.read_text().strip())).hexdigest(),
        "scriptsig_bytes": len(ss),
        "scriptsig_items": len(it),
        "classes": dict(classes),
        "der_entries": ders,
        "r_point_distribution": dist,
        "filter": {
            "dead_frac_1byte_r": dead_1byte,
            "dead_frac_weighted": dead_w,
            "extra_bits_per_stage": filter_bits,
            "stages_matching_recoverable": stages,
            "stages": stages,
            "total_bits_model": total_bits,
            "published_der_trials_log2": published,
            "published_minus_model_bits": published - total_bits,
            "cost_inflation": 2 ** (total_bits - published),
        },
    }
    OUT.write_text(json.dumps(rec, indent=2))

    print(f"scriptSig {len(ss)} B, {len(it)} 项")
    print("classes:", dict(classes))
    for d in ders:
        print(f"  DER len={d['len']} r={d['r']} s_bits={d['s_bits']} "
              f"points(w2)={d['points_want2']} points(w4)={d['points_want4']}")
    print(f"1字节 r 死率 {dead_1byte:.4f}  加权死率 {dead_w:.4f}  额外 {filter_bits:.4f} bit/阶段")
    print(f"模型总计 {total_bits:.3f} bit vs 发布 {published} → 差 {published-total_bits:+.3f} bit, "
          f"成本 {2**(total_bits-published):.2f}x")


if __name__ == "__main__":
    main()
