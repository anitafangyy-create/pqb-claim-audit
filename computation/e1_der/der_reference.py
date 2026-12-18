"""E1.2 — 独立实现的 32-byte Strict DER 校验器（参考实现）。

刻意不读、不复用 PQB 的 `parse_strict_der` 分支，而是按 Bitcoin Core
`IsValidSignatureEncoding`（v27.0 src/script/interpreter.cpp:107）的规则重写，
输出 (is_valid, reason_code)，便于三方差分时定位差异发生在哪一条规则上。

注意：本实现只判"编码合法性"，不判 r/s 是否 < n，也不判 LOW_S —— 与
IsValidSignatureEncoding 的边界完全一致（PQB 的 DER-only 谓词正是只用这一层）。
"""
from __future__ import annotations

SEQ_TAG = 0x30
SEQ_LEN = 0x1D
TOTAL = 32

REASONS = (
    "OK",
    "INVALID_DIGEST_LEN",
    "INVALID_SEQ_HEADER",
    "INVALID_SEQ_LEN",
    "MISSING_R_TAG",
    "ZERO_LEN_R",
    "OVERFLOW_R",
    "MISSING_S_TAG",
    "ZERO_LEN_S",
    "LENGTH_MISMATCH",
    "NEGATIVE_R",
    "NON_MINIMAL_ZERO_R",
    "NEGATIVE_S",
    "NON_MINIMAL_ZERO_S",
)


def parse_strict_der_reference(digest: bytes) -> tuple[bool, str]:
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != TOTAL:
        return False, "INVALID_DIGEST_LEN"

    # Core 还要求 9 <= size <= 73；32 恒满足，保留判断以备将来换长度
    if not (9 <= TOTAL <= 73):
        return False, "INVALID_DIGEST_LEN"

    der = digest[:31]
    if der[0] != SEQ_TAG:
        return False, "INVALID_SEQ_HEADER"
    if der[1] != SEQ_LEN:
        return False, "INVALID_SEQ_LEN"

    if der[2] != 0x02:
        return False, "MISSING_R_TAG"
    lr = der[3]
    if lr == 0:
        return False, "ZERO_LEN_R"
    if 5 + lr >= TOTAL:          # S 的长度字节必须还在签名内
        return False, "OVERFLOW_R"
    r0 = der[4]
    if r0 & 0x80:
        return False, "NEGATIVE_R"
    if lr > 1 and r0 == 0x00 and not (der[5] & 0x80):
        return False, "NON_MINIMAL_ZERO_R"

    s_tag_at = 4 + lr
    if der[s_tag_at] != 0x02:
        return False, "MISSING_S_TAG"
    ls = der[5 + lr]
    if ls == 0:
        return False, "ZERO_LEN_S"
    if lr + ls + 7 != TOTAL:
        return False, "LENGTH_MISMATCH"

    s0 = der[6 + lr]
    if s0 & 0x80:
        return False, "NEGATIVE_S"
    if ls > 1 and s0 == 0x00 and not (der[7 + lr] & 0x80):
        return False, "NON_MINIMAL_ZERO_S"

    return True, "OK"


def parsed_values(digest: bytes):
    """合法时返回 (r, s) 整数，否则 None —— 与官方 parse_strict_der 的可比值。"""
    ok, _ = parse_strict_der_reference(digest)
    if not ok:
        return None
    lr = digest[3]
    ls = digest[5 + lr]
    return (
        int.from_bytes(digest[4:4 + lr], "big"),
        int.from_bytes(digest[6 + lr:6 + lr + ls], "big"),
    )


def build_der(lr: int, ls: int, r_body: bytes, s_body: bytes, hashtype: int = 1) -> bytes:
    """按给定切分拼一个 32 字节 digest，用于构造正样本/边界样本。"""
    assert len(r_body) == lr and len(s_body) == ls and lr + ls == 25
    der = bytes([SEQ_TAG, SEQ_LEN, 0x02, lr]) + r_body + bytes([0x02, ls]) + s_body
    assert len(der) == 31
    return der + bytes([hashtype & 0xFF])
