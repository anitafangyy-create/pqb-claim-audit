#!/usr/bin/env python3
"""S5 窗口复核：对固定预算扫描的命中做 CPU 独立复算（窗口级，非全量）。

用法: python3 s5_verify_windows.py <raw.json> <salt_hex22> <k> <m> <nbytes> <target_hex> [half]

四个窗口：
  1. 首命中 [x1-half, x1+half)
  2. 末命中 [xk-half, xk+half)
  3/4. 由 SHA256(salt || "window" || i) 确定性推导的两个窗口（避免事后挑选）

输出 results/<raw 名>.windows.json，含每个窗口的 GPU 侧命中与 CPU 侧命中及是否一致。
"""
import json, sys, hashlib, subprocess, os

S4CPU = "./s4_cpu_verify"


def window_count(hits, lo, hi):
    return [x for x in hits if lo <= x < hi]


def main():
    raw_path = sys.argv[1]
    d = json.load(open(raw_path))
    # 优先从产物自带的 target_hex / salt_hex 读取（kernel 现已回写），
    # CLI 参数仅作旧产物的兜底，且若同时给出必须与产物一致。
    if "salt_hex" in d and "target_hex" in d:
        salt_hex, tgt = d["salt_hex"], d["target_hex"]
        k, m, nbytes = d["k"], d["m"], d["nbytes"]
        if len(sys.argv) >= 7:  # 允许显式传参，但不一致即拒绝
            assert sys.argv[2] == salt_hex, "CLI salt 与产物 salt_hex 不一致"
            assert sys.argv[6] == tgt, "CLI target 与产物 target_hex 不一致"
        half = int(sys.argv[7]) if len(sys.argv) > 7 else 64
    else:
        salt_hex, k, m, nbytes, tgt = sys.argv[2:7]
        half = int(sys.argv[7]) if len(sys.argv) > 7 else 64
    k, m, nbytes = int(k), int(m), int(nbytes)
    N = d["n"]
    hits = d["indices"]
    assert d["k"] == k and d["m"] == m and d["nbytes"] == nbytes
    salt = bytes.fromhex(salt_hex)
    assert len(salt) == 22
    assert tgt.lower() == tgt and len(tgt) == 2 * nbytes

    wins = []
    if hits:
        wins.append(("first_hit", max(0, hits[0] - half), min(N, hits[0] + half)))
        wins.append(("last_hit", max(0, hits[-1] - half), min(N, hits[-1] + half)))
    for i in (0, 1):
        h = hashlib.sha256(salt + b"window" + str(i).encode()).digest()
        c = int.from_bytes(h[:8], "little") % max(1, N - 2 * half)
        wins.append((f"salt_window_{i}", c, min(N, c + 2 * half)))

    # 去重（区间完全相同才去重）
    seen, uniq = set(), []
    for w in wins:
        key = (w[1], w[2])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(w)

    out = {"raw": os.path.basename(raw_path), "raw_sha256": None,
           "k": k, "m": m, "nbytes": nbytes, "n_batches": N,
           "coverage": "window only — NOT a full recount", "windows": []}

    h = hashlib.sha256()
    with open(raw_path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    out["raw_sha256"] = h.hexdigest()

    all_ok = True
    for name, lo, hi in uniq:
        n = hi - lo
        cmd = [S4CPU, str(k), str(m), str(nbytes), tgt, salt_hex, str(lo), str(n)]
        r = subprocess.run(cmd, capture_output=True, text=True, check=True)
        cpu = json.loads(r.stdout)
        cpu_hits = cpu["indices"]
        gpu_hits = window_count(hits, lo, hi)
        ok = cpu_hits == gpu_hits
        all_ok &= ok
        out["windows"].append({
            "name": name, "start": lo, "batches": n, "hashes": n * m,
            "gpu_hits": gpu_hits, "cpu_hits": cpu_hits,
            "cpu_count": cpu["count"], "match": ok,
        })
        print(f"[{name}] [{lo}, {hi})  gpu={len(gpu_hits)} cpu={cpu['count']} match={ok}")

    out["all_match"] = all_ok
    out["wording"] = "窗口一致；不得表述为全量一致或实现正确性全范围证明"
    dst = raw_path.replace(".json", ".windows.json")
    json.dump(out, open(dst, "w"), indent=2, ensure_ascii=False)
    print("all_match =", all_ok, "->", dst)


if __name__ == "__main__":
    main()
