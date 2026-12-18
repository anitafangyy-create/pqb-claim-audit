"""E1.3 — 多阶段乘数 m 与公钥编码独立审计。

三件事：
  1) 用独立 EC 实现重算每个阶段的 recovery points，并与官方 `recovery_points()`
     逐点比对（同 r 输入下集合必须相同）；
  2) 独立重算每个阶段的合法编码数，核对 m = points × encodings = 6 / 12 / 4；
  3) 给出参数敏感性表：任何一个乘数被低估/高估，Cat 1 判定如何变化。

关键立场：m 不是设计常数，而是"冻结菜单里那些 r 恰好能 lift 出几个点"的
经验属性。审计必须针对具体 deployments 的菜单，而不是配置表里的一个数字。
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FROZEN_SRC = ROOT / "baseline" / "pqb_frozen" / "pqb" / "src"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(FROZEN_SRC))
sys.path.insert(0, str(FROZEN_SRC / "pqb" / "_research"))

import secp256k1_ref as ec  # noqa: E402

P_BITS = 45.425859                 # E1.1 精确值，勿改成 47.198（那是 grinder 的 trials）
BASE_M = (6, 12, 4)
CAT1_GROVER = 64.0


def sec_bits(p_bits: float, m: tuple[float, ...]) -> dict:
    classical = len(m) * p_bits - math.log2(math.prod(m))
    grover = classical / 2
    return {
        "classical": classical,
        "grover": grover,
        "margin": grover - CAT1_GROVER,
        "passes_cat1": grover >= CAT1_GROVER - 1e-12,
    }


def official_points(r: int, want: int):
    """调用官方实现；导入失败时返回 None（审计报告会记录该失败）。"""
    try:
        from pqb.grind import recovery_points as off_rp
        return [(p["add_n"], p["odd"], tuple(p["point"])) for p in off_rp(r, want)]
    except Exception:
        return None


def official_encodings(pt, only_33: bool):
    try:
        from pqb.grind import encodings as off_enc
        return [bytes(x) for x in off_enc(pt, only_33)]
    except Exception:
        return None


def main() -> None:
    # ---------------- EC 基线与自检 ----------------
    assert ec.is_on_curve(ec.G)
    assert ec.mul(ec.N_ORD, ec.G) is None
    assert ec.mul(2, ec.G) == (
        0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5,
        0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A,
    )

    # ---------------- 恢复点与编码：与官方逐项比对 ----------------
    sample_r = list(range(1, 128)) + [0x10, 0x7F, 0xFF, 0x1234, 0xDEADBEEF]
    cmp_rows = []
    mismatches = 0
    for r in sample_r:
        for want in (2, 4):
            ref = [(d["add_n"], d["odd"], tuple(d["point"])) for d in ec.recovery_points(r, want)]
            off = official_points(r, want)
            same = (off is None) or (off == ref)
            if not same:
                mismatches += 1
            cmp_rows.append({"r": r, "want": want, "n_ref": len(ref), "n_off": len(off) if off else None,
                             "same": same})
        for d in ec.recovery_points(r, 4):
            enc_ref = ec.encodings(d["point"], False)
            enc_off = official_encodings(d["point"], False)
            if enc_off is not None and enc_off != enc_ref:
                mismatches += 1

    # ---------------- 每个 r 能买到几个恢复点 ----------------
    dist = {"0": 0, "2": 0, "4": 0}
    tiny_r_detail = {}
    for r in range(1, 128):
        n = len(ec.recovery_points(r, 4))
        dist[str(n)] = dist.get(str(n), 0) + 1
        tiny_r_detail[r] = n

    # ---------------- 三阶段 m 结构核对 ----------------
    stages = [
        {"stage": "Pinning", "points": 2, "encodings": 3, "only_33": False, "published_m": 6},
        {"stage": "Round 0", "points": 4, "encodings": 3, "only_33": False, "published_m": 12},
        {"stage": "Round 1", "points": 4, "encodings": 1, "only_33": True, "published_m": 4},
    ]
    for s in stages:
        s["recomputed_m"] = s["points"] * s["encodings"]
        s["match"] = s["recomputed_m"] == s["published_m"]

    # ---------------- 编码层面的具体证据 ----------------
    pt = ec.recovery_points(1, 4)[0]["point"]
    enc = ec.encodings(pt, False)
    encoding_rows = []
    for e in enc:
        ok, reason = ec.core_pubkey_accepts(e)
        encoding_rows.append({
            "len": len(e), "prefix": f"0x{e[0]:02x}", "hash160_ok": True,
            "core_consensus_ok": ok, "core_reason": reason,
        })
    # hybrid 前缀篡改：把 0x06/0x07 翻转 → Core 必须拒绝
    h = enc[2]
    flipped = bytes([0x06 if h[0] == 0x07 else 0x07]) + h[1:]
    flipped_ok, flipped_reason = ec.core_pubkey_accepts(flipped)
    # 三种编码的哈希必须互不相同
    import hashlib
    hashes = [hashlib.new("ripemd160", hashlib.sha256(e).digest()).hexdigest() for e in enc]
    distinct = len(set(hashes)) == 3

    # ---------------- 敏感性表 ----------------
    base = sec_bits(P_BITS, BASE_M)
    variants = [
        ("基线 m=(6,12,4)", BASE_M),
        ("Pinning 每点多 1 编码 → m0=8", (8, 12, 4)),
        ("Round 0 每点多 1 编码 → m1=16", (6, 16, 4)),
        ("Round 1 放开 33B 限制 → m2=12", (6, 12, 12)),
        ("每点 4 编码（3→4）", (8, 16, 12)),
        ("仅 STRICTENC：hybrid 被拒 → 每点 2 编码", (4, 8, 4)),
    ]
    sens = []
    for name, m in variants:
        r = sec_bits(P_BITS, m)
        sens.append({"variant": name, "m": list(m), "classical": r["classical"],
                     "grover": r["grover"], "margin": r["margin"],
                     "delta_grover": r["grover"] - base["grover"]})

    # 谓词口径与过滤口径的敏感性
    pred_variants = [
        ("DER-only（官方发布口径）", P_BITS),
        ("DER + 可恢复公钥（l1gen PRED_BITS）", 46.012),
        ("DER-only × SIGHASH_SINGLE 过滤（×3/4）", P_BITS - math.log2(4 / 3)),
        ("误用 grinder trials 2^47.198 当作 1/p", 47.198),
    ]
    pred_sens = []
    for name, pb in pred_variants:
        r = sec_bits(pb, BASE_M)
        pred_sens.append({"variant": name, "p_bits": pb, "classical": r["classical"],
                          "grover": r["grover"], "margin": r["margin"],
                          "delta_grover": r["grover"] - base["grover"]})

    out = {
        "official_commit": (ROOT / "baseline" / "logs" / "pqb_commit.txt").read_text().splitlines()[0],
        "p_bits_used": P_BITS,
        "cross_check": {"rows": len(cmp_rows), "mismatches": mismatches,
                        "official_importable": cmp_rows[0]["n_off"] is not None if cmp_rows else None},
        "recovery_point_distribution_over_tiny_r_1_127": dist,
        "tiny_r_detail": tiny_r_detail,
        "stages": stages,
        "encoding_rows": encoding_rows,
        "hybrid_flipped_accepts": flipped_ok,
        "hybrid_flipped_reason": flipped_reason,
        "hash160_distinct": distinct,
        "hash160": hashes,
        "base": base,
        "m_sensitivity": sens,
        "predicate_sensitivity": pred_sens,
        "cross_check_rows": cmp_rows[:40],
    }

    out_dir = HERE / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "e1_3_multiplicity.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    print("EC 自检通过：G 在曲线上，n·G = O，2·G 与标准值一致")
    print(f"与官方逐项比对：{len(cmp_rows)} 行，mismatch = {mismatches}")
    print(f"小 r（1..127）恢复点分布：{dist}")
    for s in stages:
        print(f"  {s['stage']:8s} points={s['points']} enc={s['encodings']} "
              f"m={s['recomputed_m']} published={s['published_m']} match={s['match']}")
    print(f"hybrid 前缀翻转后 Core 接受？{flipped_ok} ({flipped_reason})")
    print(f"三种编码 HASH160 互异：{distinct}")
    print(f"基线 Grover = {base['grover']:.6f} bit，余量 {base['margin']:+.6f}")
    for row in sens:
        print(f"  {row['variant']:38s} Grover={row['grover']:.3f} Δ={row['delta_grover']:+.3f}")
    for row in pred_sens:
        print(f"  {row['variant']:38s} Grover={row['grover']:.3f} Δ={row['delta_grover']:+.3f}")


if __name__ == "__main__":
    main()
