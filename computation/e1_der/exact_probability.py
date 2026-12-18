"""E1.1 — Strict DER 接受集的精确组合计数。

对象：32 字节 digest，前 31 字节被当作 DER 签名主体，最后一个字节是 hashtype。
判据：Bitcoin Core `IsValidSignatureEncoding`（BIP66 起为共识规则）。

计数是精确整数运算，不做 Monte Carlo。结论用 Fraction 保存，避免 float 误差污染
后续的安全位数推导。
"""
from __future__ import annotations

import json
import math
from fractions import Fraction
from pathlib import Path

# 32 字节 digest 的结构约束：0x30 0x1d, 两个 INTEGER, 尾部 1 字节 hashtype
SEQ_TAG = 0x30
SEQ_LEN = 0x1D          # 29 = 31 - 2
TOTAL = 32
HASHTYPE_DOMAIN = 256
INT_TOTAL = 25          # len_r + len_s


def valid_integer_count(length: int) -> int:
    """长度为 length 的 DER INTEGER 字节串中，满足 BIP66 整数规则的数量。

    规则（interpreter.cpp）：
      1. 长度 >= 1，零长度非法；
      2. 首字节最高位不得为 1（禁止负数编码）；
      3. 长度 > 1 时，若首字节为 0x00，则次字节最高位必须为 1
         （前置零只能用于把一个本来为负的数变成正数）。

    L = 1：0x00..0x7f，共 128 个。
    L >= 2：
      - 无填充：首字节 0x01..0x7f（127 种），其余 L-1 字节任意 → 127 * 256^(L-1)
      - 有填充：首字节 0x00，次字节 0x80..0xff（128 种），其余 L-2 字节任意
                → 128 * 256^(L-2)
    """
    if length < 1:
        raise ValueError("DER INTEGER length must be >= 1")
    if length == 1:
        return 128
    return 127 * 256 ** (length - 1) + 128 * 256 ** (length - 2)


def exact_der_probability(hashtype_domain_size: int = HASHTYPE_DOMAIN) -> dict:
    per_split: dict[str, int] = {}
    total_valid = 0
    for lr in range(1, INT_TOTAL):
        ls = INT_TOTAL - lr
        count = hashtype_domain_size * valid_integer_count(lr) * valid_integer_count(ls)
        per_split[f"lr={lr:02d},ls={ls:02d}"] = count
        total_valid += count

    prob = Fraction(total_valid, 2 ** 256)
    bits = -math.log2(float(prob))
    return {
        "hashtype_domain_size": hashtype_domain_size,
        "valid_count": total_valid,
        "probability_exact": f"{prob.numerator}/{prob.denominator}",
        "probability_denominator_log2": prob.denominator.bit_length() - 1,
        "probability_float": float(prob),
        "neg_log2_p": bits,
        "per_split_counts": per_split,
    }


def sec_from_p(p_bits: float, m: tuple[int, ...]) -> dict:
    """SEC = sum(log2(1/p) - log2(m_i))；Grover 口径折半。"""
    classical = len(m) * p_bits - math.log2(math.prod(m))
    return {
        "classical_bits": classical,
        "grover_bits": classical / 2,
        "nist_cat1_margin": classical / 2 - 64.0,
    }


def main() -> None:
    res = exact_der_probability()
    out_dir = Path(__file__).resolve().parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 自检：约分后的分数必须与 valid_count / 2^256 严格相等
    num, den = (int(x) for x in res["probability_exact"].split("/"))
    assert Fraction(num, den) == Fraction(res["valid_count"], 2 ** 256)
    assert res["probability_denominator_log2"] == 65, res["probability_denominator_log2"]

    sec = sec_from_p(res["neg_log2_p"], (6, 12, 4))
    res["security"] = sec

    payload = {k: v for k, v in res.items() if k != "per_split_counts"}
    payload["security"] = sec
    with open(out_dir / "e1_1_exact_der.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    with open(out_dir / "e1_1_per_split.csv", "w", encoding="utf-8") as f:
        f.write("lr,ls,valid_count\n")
        for k, v in res["per_split_counts"].items():
            lr_s, ls_s = k.replace("lr=", "").split(",ls=")
            f.write(f"{int(lr_s)},{int(ls_s)},{v}\n")

    print(f"valid_count            = {res['valid_count']}")
    print(f"p (exact, reduced)     = {res['probability_exact']}")
    print(f"p (float)              = {res['probability_float']:.6e}")
    print(f"-log2(p)               = {res['neg_log2_p']:.6f} bits")
    print(f"SEC (m=6,12,4)         = {sec['classical_bits']:.6f} bits")
    print(f"Grover                 = {sec['grover_bits']:.6f} bits")
    print(f"Cat-1 margin           = {sec['nist_cat1_margin']:+.6f} bits")


if __name__ == "__main__":
    main()
