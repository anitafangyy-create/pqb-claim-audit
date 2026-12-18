#!/usr/bin/env python3
"""s5_analyze.py — S5 正式判定程序（执行前冻结，不得在执行后修改）

主判据：精确 Binomial 的两侧单尾检验（TOST），每侧 alpha=0.01。
交叉校验：Poisson 闭式；两者判定必须一致，否则拒绝出结论。
冻结链：执行前与分析前都必须通过 s5_SEAL.json 校验（prereg + manifest + 逐文件哈希）。

输入：
  results/s5_run.json                s5_budget 原始输出（固定预算扫描，只读）
  results/s5_prereg.json             冻结的预注册文件（只读）
  results/s5_freeze_manifest.sha256  冻结清单（只读）
  results/s5_SEAL.json               冻结链锚点（只读）
输出：
  results/s5_result.json             判定记录（含全部中间量与输入哈希）

用法：
  python3 s5_analyze.py results/s5_run.json results/s5_prereg.json
  python3 s5_analyze.py <run> <prereg> --dry-run    # 仅放宽预算一致性，结论不可引用
  python3 s5_analyze.py <run> <prereg> --skip-seal  # 仅在没有冻结链时做通路测试

严格模式（默认）下，以下任一不满足即拒绝出结论：
  冻结链校验不通过（退出码 4）；
  run 的 k/m/nbytes/target_hex/salt_hex/n 与预注册冻结值逐字段相等；
  waves_overflow == 0；count == len(indices)；indices 严格递增且都在 [0,n)；
  run 的 hashes == n*m。
退出码：0 正常出结论；3 输入无效；4 冻结链不一致。
本程序不写 prereg / manifest / SEAL，任何写入这三者的路径都会被拒绝。
"""
import json
import os
import sys

import s5_equiv_lib as L

PREREG_PROTECTED = ("s5_prereg.json", "s5_freeze_manifest.sha256", "s5_SEAL.json")


def _get_arg(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def main():
    run_path, prereg_path = sys.argv[1], sys.argv[2]
    rest = sys.argv[3:]
    dry = "--dry-run" in rest
    skip_seal = "--skip-seal" in rest
    manifest_path = _get_arg("--manifest", "results/s5_freeze_manifest.sha256")
    seal_path = _get_arg("--seal", "results/s5_SEAL.json")
    out_path = _get_arg("--out", "results/s5_result.json")

    if os.path.basename(out_path) in PREREG_PROTECTED:
        print("REFUSED: 输出路径指向冻结材料，拒绝写入")
        return 3

    # ---------- 1. 冻结链 ----------
    if skip_seal:
        seal_rec = {"ok": None, "skipped": True,
                    "reasons": ["--skip-seal：未校验冻结链，本记录不可作为正式结论"]}
    else:
        seal_rec = L.verify_seal(prereg_path, manifest_path, seal_path)
        seal_rec["manifest"] = manifest_path
        seal_rec["seal"] = seal_path
        if not seal_rec["ok"]:
            json.dump({"status": "REFUSED_SEAL_MISMATCH",
                       "reasons": seal_rec["reasons"],
                       "seal_check": seal_rec,
                       "run_sha256": L.sha256_file(run_path),
                       "prereg_sha256": L.sha256_file(prereg_path)},
                      open(out_path, "w"), indent=2, ensure_ascii=False)
            print("REFUSED (seal):", seal_rec["reasons"])
            return 4

    # ---------- 2. 输入一致性 ----------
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
                   "run_sha256": L.sha256_file(run_path),
                   "seal_check": seal_rec},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED:", fails)
        return 3

    # ---------- 3. 主判据：精确 Binomial ----------
    n = run["n"]
    X = run["count"]
    q0 = fp["q_m"] if "q_m" in fp else L.q_m(K, M)
    lam0 = n * q0

    reg_b = L.binom_pass_range(n, q0, delta, alpha)
    reg_p = L.pass_range(lam0, delta, alpha)
    tost = L.binom_tost(X, n, q0, delta, alpha)
    pois = L.decide(X, lam0, delta, alpha)
    # 区域法与单尾检验法必须同判（同一实现的两种写法，防漂移）
    region_verdict = bool(reg_b is not None and reg_b[0] <= X <= reg_b[1])
    if tost["equivalence_declared"] != region_verdict:
        print("REFUSED: 单尾检验与接受域判定不一致（实现漂移）")
        json.dump({"status": "REFUSED_IMPLEMENTATION_DRIFT",
                   "x": X, "tost": tost, "region": reg_b},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        return 3
    if pois["equivalence_declared"] != tost["equivalence_declared"]:
        print("REFUSED: Binomial 与 Poisson 判定不一致，须重审抽样模型")
        json.dump({"status": "REFUSED_MODEL_DISAGREEMENT",
                   "x": X, "binom": tost, "poisson": pois},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        return 3
    # 预注册里声明的接受域必须与实际算出的相同
    decl = pre.get("acceptance_region") or {}
    if decl.get("x_min") != reg_b[0] or decl.get("x_max") != reg_b[1]:
        print("REFUSED: 预注册声明的接受域与实际计算不符")
        json.dump({"status": "REFUSED_PREREG_REGION_MISMATCH",
                   "declared": decl, "computed": {"x_min": reg_b[0], "x_max": reg_b[1]}},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        return 3

    dci = L.binom_delta_ci(X, n, q0, alpha)
    d_hat = L.delta_of_x(X, lam0) if X > 0 else None

    out = {
        "dry_run": dry,
        "not_a_result": bool(dry or skip_seal),
        "status": "OK",
        "inputs": {
            "run": {"file": os.path.basename(run_path), "sha256": L.sha256_file(run_path)},
            "prereg": {"file": os.path.basename(prereg_path), "sha256": L.sha256_file(prereg_path)},
            "manifest": {"file": os.path.basename(manifest_path),
                         "sha256": L.sha256_file(manifest_path)} if os.path.exists(manifest_path) else None,
            "seal": {"file": os.path.basename(seal_path),
                     "sha256": L.sha256_file(seal_path)} if os.path.exists(seal_path) else None,
        },
        "code": {
            "analyzer": {"file": "s5_analyze.py", "sha256": L.sha256_file(__file__)},
            "equiv_lib": {"file": "s5_equiv_lib.py", "sha256": L.sha256_file("s5_equiv_lib.py")},
        },
        "seal_check": seal_rec,
        "frozen": {"k": K, "m": M, "nbytes": NB, "n_batches": n, "q_m": q0,
                   "hashes": run["hashes"], "lambda_model": lam0,
                   "delta_bits": delta, "alpha_one_sided": alpha},
        "observed": {"x": X, "hit_indices": idx},
        "primary_test_binomial": {
            "method": "精确 Binomial 两侧单尾（TOST）",
            "p_high_side": tost["p_high_side"], "p_low_side": tost["p_low_side"],
            "alpha": alpha,
            "reject_H0_high": tost["reject_H0_high"],
            "reject_H0_low": tost["reject_H0_low"],
            "equivalence_declared": tost["equivalence_declared"],
            "acceptance_region": {"x_min": reg_b[0], "x_max": reg_b[1]},
        },
        "cross_check_poisson": {
            "method": "同构的两侧单尾（闭式），仅校验",
            "acceptance_region": {"x_min": reg_p[0], "x_max": reg_p[1]},
            "delta_ci_from_ci_inversion": pois["delta_ci"],
            "equivalence_declared": pois["equivalence_declared"],
            "agrees_with_primary": True,
        },
        "estimator_readout": {
            "delta_hat_bits": d_hat,
            "delta_ci_binom": dci["delta_ci"],
            "lambda_ci_binom": dci["lam_ci"],
            "note": ("Delta_hat 与区间只作读数：判定走计数 X 的单尾概率比较，"
                     "不经 Delta_hat 的近似；Jensen 偏倚不影响 size。"),
        },
        "decision": "EQUIVALENCE_DECLARED" if tost["equivalence_declared"]
                    else "EQUIVALENCE_NOT_DECLARED",
        "wording": (
            "本次判定只针对合成前缀谓词（k=40、固定盐、固定目标）下的随机搜索命中计数，"
            "不构成真实 PQB DER 谓词的安全性结论；也不代表实现已被全量复核。"
        ),
    }
    if out["not_a_result"]:
        out["decision"] = "DRY_RUN_ONLY" if dry else "NOT_A_RESULT_SEAL_SKIPPED"
    json.dump(out, open(out_path, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({k: out[k] for k in ("decision", "observed")}, indent=2, ensure_ascii=False))
    print(json.dumps(out["primary_test_binomial"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())