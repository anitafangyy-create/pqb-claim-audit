"""E1.2 — 三方差分测试。

三份实现：
  A 官方 `pqb.grind.parse_strict_der`（冻结 commit e99da3d2…）
  B 独立参考实现 `der_reference.parse_strict_der_reference`
  C Bitcoin Core v27.0 `IsValidSignatureEncoding` 的逐行 C 移植（core_der_port.c）

两组语料：
  1) 结构化边界集：对 24 种 (lr, ls) 切分逐一构造合法/非法样本；
  2) 条件随机集：固定前缀 `30 1d 02`，其余随机，命中率约 2^-21.43，
     用于在大样本上检验三份实现是否逐样本一致。

用法：
  python3 boundary_tests.py --n 100000000
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FROZEN_SRC = ROOT / "baseline" / "pqb_frozen" / "pqb" / "src"

sys.path.insert(0, str(HERE))
sys.path.insert(0, str(FROZEN_SRC))

from der_reference import build_der, parse_strict_der_reference  # noqa: E402

try:
    from pqb.grind import parse_strict_der as official_parse  # noqa: E402
    OFFICIAL_AVAILABLE = True
except Exception as exc:                     # pragma: no cover
    OFFICIAL_AVAILABLE = False
    OFFICIAL_ERROR = repr(exc)


# ------------------------------------------------------------------ C 参照实现
def build_c_port() -> Path:
    """按平台分目录缓存，避免 macOS 编译的 Mach-O 二进制被同步到 Linux 后 Exec format error。"""
    src = HERE / "core_der_port.c"
    out = HERE / "build" / f"core_der_port-{sys.platform}"
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
        if not cc:
            raise SystemExit("找不到 C 编译器（clang/gcc/cc）")
        subprocess.run([cc, "-O2", "-o", str(out), str(src)], check=True)
    return out


def c_port_batch(digests: list[bytes]) -> list[tuple[bool, str]]:
    exe = build_c_port()
    inp = "\n".join(d.hex() for d in digests) + "\n"
    proc = subprocess.run([str(exe)], input=inp, capture_output=True, text=True, check=True)
    out: list[tuple[bool, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split()
        out.append((parts[0] == "1", "OK" if parts[0] == "1" else parts[1]))
    assert len(out) == len(digests), (len(out), len(digests))
    return out


# ------------------------------------------------------------------ 结构化语料
def structured_corpus() -> list[dict]:
    cases: list[dict] = []

    def add(name, lr, digest, expect, note=""):
        cases.append({"group": name, "lr": lr, "hex": digest.hex(), "expect": expect, "note": note})

    for lr in range(1, 25):
        ls = 25 - lr

        # 正样本 1：最小正整数（首字节 0x01）
        r = bytes([0x01]) + bytes(lr - 1)
        s = bytes([0x01]) + bytes(ls - 1)
        add("positive_minimal", lr, build_der(lr, ls, r, s), True)

        # 正样本 2：最大无填充整数（末字节 0xff）
        r = bytes([0x7f]) + b"\xff" * (lr - 1)
        s = bytes([0x7f]) + b"\xff" * (ls - 1)
        add("positive_nopad_max", lr, build_der(lr, ls, r, s), True)

        # 正样本 3：需要前置零的负数转正（仅 L >= 2）
        if lr >= 2:
            r = bytes([0x00, 0x80]) + bytes(lr - 2)
            s = bytes([0x01]) + bytes(ls - 1)
            add("positive_padded", lr, build_der(lr, ls, r, s), True)
        if ls >= 2:
            s = bytes([0x00, 0x80]) + bytes(ls - 2)
            r = bytes([0x01]) + bytes(lr - 1)
            add("positive_padded_s", lr, build_der(lr, ls, r, s), True)

        # 负样本：R 首字节最高位为 1（负数编码）
        r = bytes([0x80]) + bytes(lr - 1)
        s = bytes([0x01]) + bytes(ls - 1)
        add("neg_negative_r", lr, build_der(lr, ls, r, s), False)

        # 负样本：S 首字节最高位为 1
        r = bytes([0x01]) + bytes(lr - 1)
        s = bytes([0x80]) + bytes(ls - 1)
        add("neg_negative_s", lr, build_der(lr, ls, r, s), False)

        # 负样本：非最小前置零（0x00 后接高位为 0 的字节），仅 L >= 2
        if lr >= 2:
            r = bytes([0x00, 0x01]) + bytes(lr - 2)
            s = bytes([0x01]) + bytes(ls - 1)
            add("neg_nonminimal_zero_r", lr, build_der(lr, ls, r, s), False)
        if ls >= 2:
            s = bytes([0x00, 0x01]) + bytes(ls - 2)
            r = bytes([0x01]) + bytes(lr - 1)
            add("neg_nonminimal_zero_s", lr, build_der(lr, ls, r, s), False)

        # 负样本：TAG 篡改
        d = bytearray(build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                bytes([0x01]) + bytes(ls - 1)))
        d[2] = 0x03
        add("neg_bad_r_tag", lr, bytes(d), False)
        d = bytearray(build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                bytes([0x01]) + bytes(ls - 1)))
        d[4 + lr] = 0x03
        add("neg_bad_s_tag", lr, bytes(d), False)
        d = bytearray(build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                bytes([0x01]) + bytes(ls - 1)))
        d[0] = 0x31
        add("neg_bad_seq_tag", lr, bytes(d), False)
        d = bytearray(build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                bytes([0x01]) + bytes(ls - 1)))
        d[1] = 0x1c
        add("neg_bad_seq_len", lr, bytes(d), False)
        d = bytearray(build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                bytes([0x01]) + bytes(ls - 1)))
        d[5 + lr] = (25 - lr + 1) & 0xFF
        add("neg_bad_s_len", lr, bytes(d), False)

        # hashtype 边界：谓词层不关心，但记录 256 全域中的 5 个代表值
        for ht in (0x00, 0x01, 0x03, 0x81, 0xFF):
            cases.append({
                "group": "hashtype_sweep", "lr": lr,
                "hex": build_der(lr, ls, bytes([0x01]) + bytes(lr - 1),
                                 bytes([0x01]) + bytes(ls - 1), ht).hex(),
                "expect": True, "note": f"hashtype=0x{ht:02x}",
            })

    # 长度类边界：lr = 0 / lr = 25 在 32 字节结构下不可编码，用篡改表达
    d = bytearray(b"\x30\x1d" + bytes([0x02, 0x00]) + bytes(27))
    add("neg_zero_len_r", 0, bytes(d), False)
    d = bytearray(b"\x30\x1d\x02\x19" + bytes(24) + b"\x02\x01" + bytes(2))
    add("neg_len25", 0, bytes(d), False)
    add("neg_bad_seq_len_short", 0, b"\x30\x1a" + bytes(30), False)

    return cases


# ------------------------------------------------------------------ 条件随机语料
def conditional_hits(block: np.ndarray) -> np.ndarray:
    """向量化判定：block 形状 (m, 32)，前缀已是 30 1d 02。返回命中行号。"""
    lr = block[:, 3]
    found = []
    for length in range(1, 25):
        rows = block[lr == length]
        if rows.shape[0] == 0:
            continue
        ok = rows[:, 4] < 0x80
        if length > 1:
            ok &= ~((rows[:, 4] == 0) & ((rows[:, 5] & 0x80) == 0))
        ok &= rows[:, 4 + length] == 0x02
        ok &= rows[:, 5 + length] == (25 - length)
        s0 = rows[:, 6 + length]
        ok &= s0 < 0x80
        s_len = 25 - length
        if s_len > 1:
            ok &= ~((s0 == 0) & ((rows[:, 7 + length] & 0x80) == 0))
        base = np.nonzero(lr == length)[0]
        found.append(base[ok])
    return np.concatenate(found) if found else np.zeros(0, dtype=int)


def run_conditional(n_samples: int, chunk: int, rng: np.random.Generator):
    t0 = time.time()
    hits: list[bytes] = []
    done = 0
    while done < n_samples:
        m = min(chunk, n_samples - done)
        block = rng.integers(0, 256, size=(m, 32), dtype=np.uint8)
        block[:, 0] = 0x30
        block[:, 1] = 0x1D
        block[:, 2] = 0x02
        idx = conditional_hits(block)
        for i in idx:
            hits.append(block[i].tobytes())
        done += m
    return hits, time.time() - t0


# ------------------------------------------------------------------ 主流程
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100_000_000, help="条件随机样本数")
    ap.add_argument("--chunk", type=int, default=10_000_000)
    ap.add_argument("--seed", type=int, default=20261201)
    args = ap.parse_args()

    if not OFFICIAL_AVAILABLE:                 # pragma: no cover
        raise SystemExit(f"官方 parse_strict_der 无法导入: {OFFICIAL_ERROR}")

    rng = np.random.default_rng(args.seed)
    cases = structured_corpus()
    hits, elapsed = run_conditional(args.n, args.chunk, rng)

    all_digests = [bytes.fromhex(c["hex"]) for c in cases] + hits
    c_results = c_port_batch(all_digests)

    mismatches = []
    rows = []
    for i, c in enumerate(cases):
        d = bytes.fromhex(c["hex"])
        ref = parse_strict_der_reference(d)
        off = official_parse(d)
        cok, creason = c_results[i]
        agree = (ref[0] == cok == (off is not None))
        if not agree:
            mismatches.append({
                "source": "structured", "group": c["group"], "lr": c["lr"],
                "hex": d.hex(), "expect": c["expect"],
                "official": "valid" if off is not None else "invalid",
                "reference": ref[1], "c_port": creason,
            })
        rows.append({
            "group": c["group"], "lr": c["lr"], "hex": d.hex(),
            "official_valid": off is not None, "reference_valid": ref[0],
            "reference_reason": ref[1], "c_valid": cok, "c_reason": creason,
        })

    hit_rows = []
    for j, d in enumerate(hits):
        ref = parse_strict_der_reference(d)
        off = official_parse(d)
        cok, creason = c_results[len(cases) + j]
        agree = (ref[0] and cok and (off is not None))
        if not agree:
            mismatches.append({
                "source": "conditional_hit", "hex": d.hex(),
                "official": "valid" if off is not None else "invalid",
                "reference": ref[1], "c_port": creason,
            })
        hit_rows.append({
            "hex": d.hex(),
            "official_r": off[0] if off else None,
            "official_s": off[1] if off else None,
            "reference_reason": ref[1],
            "c_reason": creason,
        })

    rate = len(hits) / args.n
    p = 780555 / 2 ** 65
    pred = p * 2 ** 24
    rows_ok = sum(1 for r in rows if r["official_valid"] == r["reference_valid"] == r["c_valid"])
    out = {
        "official_commit": (ROOT / "baseline" / "logs" / "pqb_commit.txt").read_text().splitlines()[0],
        "seed": args.seed,
        "n_conditional_samples": args.n,
        "conditional_prefix": "301d02",
        "predicted_rate": pred,
        "observed_rate": rate,
        "observed_hits": len(hits),
        "expected_hits": pred * args.n,
        "throughput_samples_per_sec": args.n / elapsed,
        "structured_cases": len(cases),
        "structured_rows": rows,
        "structured_agree": rows_ok,
        "conditional_hits_detail": hit_rows,
        "mismatches": mismatches,
        "c_port": "Bitcoin Core v27.0 IsValidSignatureEncoding, verbatim port",
    }

    out_dir = HERE / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "e1_2_diff.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    print(f"structured cases       = {len(cases)}")
    print(f"three-way agreement    = {rows_ok}/{len(cases)}")
    print(f"conditional samples    = {args.n:,}")
    print(f"observed hits          = {len(hits)}  (expected {pred * args.n:.1f})")
    print(f"observed rate          = {rate:.3e}  (predicted {pred:.3e})")
    print(f"throughput             = {args.n / elapsed / 1e6:.1f} M samples/s")
    print(f"mismatches             = {len(mismatches)}")


if __name__ == "__main__":
    main()
