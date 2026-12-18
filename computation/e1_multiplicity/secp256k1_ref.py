"""secp256k1 参考实现（纯 Python，无第三方依赖）。

只实现 E1.3 需要的部分：点加法、标量乘、lift_x、序列化、以及 Bitcoin Core
公钥解析的接受规则。刻意不引入 coincurve，保证审计链上没有外部二进制依赖。

曲线：y^2 = x^3 + 7 (mod p)，p ≡ 3 (mod 4)，故 sqrt(a) = a^((p+1)/4)。
"""
from __future__ import annotations

P_F = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_ORD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = tuple[int, int] | None   # (x, y) 或无穷远点 None


def inv(a: int) -> int:
    return pow(a, P_F - 2, P_F)


def is_on_curve(pt: Point) -> bool:
    if pt is None:
        return False
    x, y = pt
    return (y * y - (x * x * x + 7)) % P_F == 0


def add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P_F == 0:
        return None
    if a == b:
        lam = (3 * x1 * x1) * inv(2 * y1) % P_F
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P_F
    x3 = (lam * lam - x1 - x2) % P_F
    y3 = (lam * (x1 - x3) - y1) % P_F
    return (x3, y3)


def mul(k: int, pt: Point) -> Point:
    k %= N_ORD
    if k == 0 or pt is None:
        return None
    acc: Point = None
    cur: Point = pt
    while k:
        if k & 1:
            acc = add(acc, cur)
        cur = add(cur, cur)
        k >>= 1
    return acc


G: Point = (GX, GY)


def lift_x(x: int, odd: bool) -> Point:
    """给定 x 与 y 奇偶性，返回曲线点；x 不在曲线定义域时返回 None。"""
    if x < 0 or x >= P_F:
        return None
    rhs = (pow(x, 3, P_F) + 7) % P_F
    y = pow(rhs, (P_F + 1) // 4, P_F)
    if (y * y - rhs) % P_F != 0:
        return None
    if bool(y & 1) != odd:
        y = P_F - y
    return (x, y)


def format_point(pt: Point, compressed: bool) -> bytes:
    assert pt is not None
    x, y = pt
    if compressed:
        return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")
    return bytes([0x04]) + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def encodings(pt: Point, only_33: bool) -> list[bytes]:
    """与官方 `encodings()` 独立实现：compressed / uncompressed / parity-hybrid。"""
    comp = format_point(pt, True)
    if only_33:
        return [comp]
    full = format_point(pt, False)
    hybrid = bytes([0x06 | (full[64] & 1)]) + full[1:]
    return [comp, full, hybrid]


def recovery_points(r: int, want: int = 4) -> list[dict]:
    """签名 r 可恢复的公钥点：x = r 与 x = r + n，各两种 y 奇偶性。

    `want` 上限为 2 或 4。4 需要 r 与 r+n 同时落在曲线上 —— 这正是菜单
    使用极小 r（如 r = 1）的动机：不可伪造性由 s 承担，r 只负责多买两个恢复点。
    """
    out: list[dict] = []
    for add_n in (False, True):
        x = r + (N_ORD if add_n else 0)
        if x >= P_F:
            continue
        for odd in (False, True):
            pt = lift_x(x, odd)
            if pt is not None:
                cur = {"add_n": add_n, "odd": odd, "point": pt}
                if cur not in out:
                    out.append(cur)
        if len(out) >= want:
            break
    return out[:want]


# ------------------------------------------------------------------ Core 公钥解析
def core_pubkey_accepts(raw: bytes) -> tuple[bool, str]:
    """Bitcoin Core v27.0 的接受规则（pubkey.h GetLen/ValidSize + secp256k1 解析）。

    - 33 字节：前缀 0x02/0x03；
    - 65 字节：前缀 0x04，或 hybrid 0x06/0x07 且前缀奇偶性与 y 一致；
    - 必须落在曲线上（CheckECDSASignature 走 IsFullyValid）。
    """
    if not raw:
        return False, "EMPTY"
    if raw[0] in (0x02, 0x03):
        if len(raw) != 33:
            return False, "BAD_SIZE_COMPRESSED"
        x = int.from_bytes(raw[1:33], "big")
        if lift_x(x, odd=bool(raw[0] & 1)) is None:
            return False, "NOT_ON_CURVE"
        return True, "OK"
    if raw[0] in (0x04, 0x06, 0x07):
        if len(raw) != 65:
            return False, "BAD_SIZE_FULL"
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
        if (y * y - (pow(x, 3, P_F) + 7)) % P_F != 0:
            return False, "NOT_ON_CURVE"
        if raw[0] in (0x06, 0x07):
            if bool(y & 1) != bool(raw[0] == 0x07):
                return False, "HYBRID_PARITY_MISMATCH"
        return True, "OK"
    return False, "BAD_PREFIX"
