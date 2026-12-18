#!/usr/bin/env python3
"""s5_analyze.py — S5 正式判定程序（执行前冻结，不得在执行后修改）

输入：
  results/s5_run.json        s5_budget 的原始输出（固定预算扫描）
  results/s5_prereg.json     冻结的预注册文件
输出：
  results/s5_result.json     判定记录（含全部中间量与输入哈希）

用法：
  python3 s5_analyze.py results/s5_run.json results/s5_prereg.json
  python3 s5_analyze.py <run.json> <prereg.json> --dry-run   # 仅通路测试，结论不可引用

严格模式（默认）下，以下任一不满足即拒绝出结论（退出码 3）：
  run 的 k/m/nbytes/target_hex/salt_hex/n 与预注册冻结值逐字段相等；
  waves_overflow == 0；count == len(indices)；indices 严格递增且都在 [0,n)；
  run 的 hashes == n*m。
dry-run 只放宽 n（预算）一致性一项，其余校验照做，输出标记 not_a_result。
"""
import json
import os
import sys

import s5_equiv_lib as L


def sha256_file(p):
    import hashlib
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def main():
    run_path, prereg_path = sys.argv[1], sys.argv[2]
    dry = "--dry-run" in sys.argv[3:]

    run = json.load(open(run_path))
    pre = json.load(open(prereg_path))
    fp = pre["frozen_params"]
    K, M, NB = fp["k"], fp["m"], fp["nbytes"]
    delta, alpha = fp["delta_bits"], fp["alpha_one_sided"]

    fails = []
    for key, want in (("k", K), ("m", M), ("nbytes", NB),
                      ("target_hex", fp["target_hex"]), ("salt_hex", fp["salt_hex"])):
        if run.get(key) != want:
            fails.append(f"{key}: run={run.get(key)!r} frozen={want!r}")
    if not dry and run.get("n") != fp["batches"]:
        fails.append(f"n: run={run.get('n')} frozen={fp['batches']}")
    if run.get("waves_overflow", 0) != 0:
        fails.append(f"waves_overflow={run['waves_overflow']}（命中缓冲溢出，数据不可用）")
    idx = run.get("indices", [])
    if run.get("count") != len(idx):
        fails.append(f"count={run.get('count')} 与 len(indices)={len(idx)} 不符")
    if any(idx[i] >= idx[i + 1] for i in range(len(idx) - 1)):
        fails.append("indices 非严格递增")
    if any((x < 0 or x >= run["n"]) for x in idx):
        fails.append("存在越界索引")
    if run.get("hashes") != run["n"] * M:
        fails.append(f"hashes={run.get('hashes')} != n*m={run['n']*M}")
    if fails:
        json.dump({"status": "REFUSED_INPUT_INVALID", "reasons": fails,
                   "run": os.path.basename(run_path),
                   "run_sha256": sha256_file(run_path)},
                  open("results/s5_result.json", "w"), indent=2, ensure_ascii=False)
        print("REFUSED:", fails)
        return 3

    # 模型预测：lambda_0 = n * q_m（严格模式即冻结值）
    lam0 = run["n"] * L.q_m(K, M)
    X = run["count"]
    pr = L.pass_range(lam0, delta, alpha)
    rec = L.decide(X, lam0, delta, alpha)
    # 判定以接受域为准（与 decide 的两侧比较数学等价，此处只做一次显式覆盖以防实现漂移）
    rec["equivalence_declared"] = bool(pr is not None and pr[0] <= X <= pr[1])

    out = {
        "dry_run": dry,
        "not_a_result": dry,
        "inputs": {"run": os.path.basename(run_path), "run_sha256": sha256_file(run_path),
                   "prereg": os.path.basename(prereg_path),
                   "prereg_sha256": sha256_file(prereg_path)},
        "frozen": {"k": K, "m": M, "nbytes": NB, "n_batches": run["n"],
                   "hashes": run["hashes"], "lambda_model": lam0,
                   "delta_bits": delta, "alpha_one_sided": alpha},
        "observed": {"x": X, "hit_indices": idx},
        "acceptance_region": {"x_min": pr[0], "x_max": pr[1]} if pr else None,
        "test": rec,
        "decision": "EQUIVALENCE_DECLARED" if rec["equivalence_declared"]
                    else "EQUIVALENCE_NOT_DECLARED",
        "wording": (
            "本次判定只针对合成前缀谓词（k=40、固定盐、固定目标）下的随机搜索命中计数，"
            "不构成真实 PQB DER 谓词的安全性结论；也不代表实现已被全量复核。"
        ),
    }
    if dry:
        out["decision"] = "DRY_RUN_ONLY"
    json.dump(out, open("results/s5_result.json", "w"), indent=2, ensure_ascii=False)
    print(json.dumps({k: out[k] for k in ("decision", "observed", "test")},
                     indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())