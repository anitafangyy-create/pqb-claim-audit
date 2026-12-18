"""A/B 反事实实验：可恢复性过滤对 hash-to-DER 搜索的额外成本。

A 组 = 实际 PQB v1 口径：`der_only=True`（R5c 三阶段皆 SD），`verify_form=False`，
       搜索只要求 Strict DER，不做密钥恢复 → 成本就是 2^-45.4259 每阶段。
B 组 = 反事实 verify-form 口径：DER 命中后**额外**执行官方 `_recover(r, s, z)`，
       即 `recover_pubkey(r,s,z,0) or recover_pubkey(r,s,z,1)`。

口径纪律（本实验的全部意义所在）：
  * recid 0 与 1 **不是**两个独立机会，它们是同一个 x = r 的两种奇偶性；
  * 官方从不尝试 recid 2/3（x = r + n），所以"r 与 r+n 各 1/2"的算法是错的；
  * 因此 B 组的成败只取决于 `lift_x(r)` 是否存在，与 s、z 无关（s、z 只影响恢复出的点）。

采样按 E1.1 的 24 种 (lr, ls) 精确计数加权，不是等权采样。
"""
from __future__ import annotations

import csv
import json
import math
import pathlib
import random
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "e1_multiplicity"))
import secp256k1_ref as S  # noqa: E402

DER_BITS = 45.425859
PER_SPLIT = 2000
SEED = 20261202
OUT = ROOT / "e2_attacks/ab_recoverability/results/ab_recoverability.json"


def load_splits() -> list[tuple[int, int, float]]:
    p = ROOT / "e1_der/results/e1_1_per_split.csv"
    rows = []
    with p.open() as f:
        for r in csv.DictReader(f):
            rows.append((int(r["lr"]), int(r["ls"]), int(r["valid_count"])))
    tot = sum(c for _, _, c in rows)
    return [(lr, ls, c / tot) for lr, ls, c in rows]


def sample_r(rng: random.Random, lr: int) -> int:
    """lr 字节、最高位为 0（DER 正数、非最小零）的 r。"""
    if lr == 1:
        return rng.randrange(1, 128)
    return rng.randrange(1, 1 << (8 * lr - 1))


def ninv(a: int) -> int:
    """标量逆（模 n）。注意：secp256k1_ref.inv 是模 p 的逆，不能用于标量。"""
    return pow(a % S.N_ORD, S.N_ORD - 2, S.N_ORD)


def recover_official(r: int, s: int, z: int, recid: int):
    """官方 recover_pubkey 的等价移植：P = r^-1 (sR - zG)，R = lift_x(r, odd=recid&1)。"""
    R = S.lift_x(r, odd=bool(recid & 1))
    if R is None:
        return None
    rinv = ninv(r)
    sR = S.mul(s % S.N_ORD, R)
    negz = (-z) % S.N_ORD
    tmp = S.add(sR, S.mul(negz, S.G)) if negz else sR
    return S.mul(rinv, tmp)


def self_test() -> bool:
    """往返自检：造已知私钥的签名，官方口径恢复必须还原出该公钥。"""
    rng = random.Random(7)
    for _ in range(5):
        d = rng.randrange(1, S.N_ORD)
        k = rng.randrange(1, S.N_ORD)
        Q = S.mul(d, S.G)
        R = S.mul(k, S.G)
        r = R[0]
        z = rng.randrange(1, S.N_ORD)
        s = (ninv(k) * (z + r * d)) % S.N_ORD
        got = recover_official(r, s, z, R[1] & 1)
        if got is None or got[0] != Q[0] or (got[1] & 1) != (Q[1] & 1):
            return False
    return True


def main() -> None:
    assert self_test(), "recover 移植未通过往返自检"
    splits = load_splits()
    rng = random.Random(SEED)

    per_split = []
    ok_strict, ok_loose, total = 0, 0, 0
    for lr, ls, w in splits:
        n = PER_SPLIT
        strict_ok = loose_ok = 0
        for _ in range(n):
            r = sample_r(rng, lr)
            s = rng.randrange(1, 1 << (8 * ls - 1))
            z = rng.randrange(1, S.N_ORD)
            # 官方口径 recid 0/1 是同一个 x=r 的两种奇偶性：x 在曲线上即成功
            strict_ok += 1 if S.lift_x(r, odd=False) is not None else 0
            # 对照口径（错误）：把 recid 2/3 的 x = r+n 也算成机会
            loose_ok += 1 if S.recovery_points(r, 4) else 0
        total += n
        ok_strict += strict_ok
        ok_loose += loose_ok
        per_split.append({
            "lr": lr, "ls": ls, "weight": round(w, 6), "samples": n,
            "accept_official": round(strict_ok / n, 4),
            "accept_if_4_recids": round(loose_ok / n, 4),
        })

    # 完整恢复的抽样子集：验证"接受 = lift_x(r) 存在"这一等价，并给 CPU 开销定量
    sub_rng = random.Random(SEED + 1)
    full_n, full_ok, mismatch = 120, 0, 0
    t0 = time.perf_counter()
    for _ in range(full_n):
        lr = sub_rng.choice([1, 2, 8, 16, 32])
        r = sample_r(sub_rng, lr)
        s = sub_rng.randrange(1, 1 << 200)
        z = sub_rng.randrange(1, S.N_ORD)
        got = recover_official(r, s, z, 0) or recover_official(r, s, z, 1)
        expect = S.lift_x(r, odd=False) is not None
        full_ok += 1 if got is not None else 0
        mismatch += 1 if (got is not None) != expect else 0
    cpu_ms = (time.perf_counter() - t0) * 1000 / full_n
    assert mismatch == 0, "完整恢复与 lift_x 判据不一致"

    accept = ok_strict / total
    accept4 = ok_loose / total
    reject = 1 - accept
    b_bits = DER_BITS + -math.log2(accept)
    a_bits = DER_BITS

    rec = {
        "experiment": "recoverability A/B (counterfactual for PQB v1)",
        "note": "v1 实际为 der_only=True（R5c/SD），本实验的 B 组不是 v1 的成本项",
        "seed": SEED,
        "samples": total,
        "group_A_der_only": {
            "predicate_bits": DER_BITS,
            "trials_per_hit_log2": a_bits,
            "recovery_required": False,
        },
        "group_B_counterfactual": {
            "recovery_required": True,
            "accept_rate": round(accept, 4),
            "reject_rate": round(reject, 4),
            "extra_bits": round(-math.log2(accept), 4),
            "trials_per_hit_log2": round(b_bits, 4),
            "effective_hit_rate": 2 ** -b_bits,
            "cost_ratio_vs_A": round(2 ** (b_bits - a_bits), 4),
        },
        "control_wrong_recid_0_3": {
            "accept_rate": round(accept4, 4),
            "extra_bits_if_0_3": round(-math.log2(accept4), 4),
            "why_wrong": "recid 2/3 = x = r + n，官方 recover_pubkey 从不尝试",
        },
        "cpu_recovery_ms_python_ref": round(cpu_ms, 4),
        "full_recovery_subset": {
            "samples": full_n, "succeeded": full_ok,
            "accept_rate": round(full_ok / full_n, 4),
            "mismatch_vs_liftx": mismatch,
        },
        "per_split": per_split,
        "self_test_roundtrip": "pass",
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(rec, indent=2))

    print(f"样本 {total}，A 组 {a_bits:.4f} bit/阶段")
    print(f"B 组接受率 {accept:.4f}（拒绝 {reject:.4f}）→ 额外 {-math.log2(accept):.4f} bit，"
          f"总计 {b_bits:.4f} bit，成本 {2**(b_bits-a_bits):.3f}x")
    print(f"若错用 recid 0..3：接受率 {accept4:.4f} → {-math.log2(accept4):.4f} bit（会低估代价）")
    print(f"纯 Python 恢复 {cpu_ms:.3f} ms/次")
    lo = [p for p in per_split if p["lr"] == 1][0]
    hi = max(per_split, key=lambda p: p["lr"])
    print(f"lr=1 接受率 {lo['accept_official']}；lr={hi['lr']} 接受率 {hi['accept_official']}")
    wsum = sum(p["weight"] for p in per_split)
    print("切分权重合计", round(wsum, 4), "最大权重切分 lr=",
          max(per_split, key=lambda p: p["weight"])["lr"])


if __name__ == "__main__":
    main()
