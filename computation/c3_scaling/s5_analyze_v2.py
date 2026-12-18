#!/usr/bin/env python3
"""s5_analyze_v2.py — S5 判定程序（修订序列 R2 版，配合 s5_budget_v2 的输出）

与 s5_analyze.py（已冻结，不改）的区别只有输入契约，不涉及任何统计口径：
  v1 输出：count / hashes / waves_overflow
  v2 输出：hits_total / hits_saved / hits_dropped / hashes_nominal / hashes_actual /
           hashes_saved / first_hit_variant[]

新增的拒绝条件（v2 才可能检查）：
  hits_total == hits_saved + hits_dropped           缓冲计数自洽
  hits_dropped == 0                                 没有静默截断
  hits_saved == len(indices) == len(first_hit_variant)
  hashes_nominal == n*m
  hashes_actual + hashes_saved == hashes_nominal    计数与名义数自洽
  hashes_saved == Σ(m-1-v_i)                        计数与已记录的首次命中位置逐条自洽

统计判定完全复用 s5_equiv_lib（冻结，未改动）：精确 Binomial TOST 为主判据，
Poisson 交叉，接受域与单尾检验必须同判。

用法：
  python3 s5_analyze_v2.py results/s5_run_v2.json results/s5_prereg.json
  python3 s5_analyze_v2.py <run> <prereg> --dry-run | --skip-seal
退出码：0 出结论；3 输入无效；4 冻结链不一致。
"""
import json
import os
import sys

import s5_equiv_lib as L

PROTECTED = ("s5_prereg.json", "s5_freeze_manifest.sha256", "s5_SEAL.json",
             "s5_prereg_v2.json", "s5_freeze_manifest_v2.sha256", "s5_SEAL_v2.json")


def _get_arg(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def check_run_v2(run, fp, dry):
    """纯函数：返回 (problems, summary)。summary 只在 problems 为空时有意义。"""
    M = fp["m"]
    p = []
    for key, want in (("k", fp["k"]), ("m", M), ("nbytes", fp["nbytes"]),
                      ("target_hex", fp["target_hex"]), ("salt_hex", fp["salt_hex"])):
        if run.get(key) != want:
            p.append(f"{key}: run={run.get(key)!r} frozen={want!r}")
    if not dry and run.get("n") != fp["batches"]:
        p.append(f"n: run={run.get('n')} frozen={fp['batches']}")

    idx = run.get("indices", [])
    vs = run.get("first_hit_variant", [])
    tot = run.get("hits_total")
    saved = run.get("hits_saved")
    dropped = run.get("hits_dropped")

    if None in (tot, saved, dropped):
        p.append("缺少 hits_total/hits_saved/hits_dropped（不是 v2 输出？）")
        return p, None
    if dropped != 0:
        p.append(f"hits_dropped={dropped}（命中缓冲被截断，命中计数不完整）")
    if tot != saved + dropped:
        p.append(f"hits_total={tot} != hits_saved+dropped={saved + dropped}")
    if saved != len(idx):
        p.append(f"hits_saved={saved} 与 len(indices)={len(idx)} 不符")
    if len(vs) != len(idx):
        p.append(f"first_hit_variant 长度 {len(vs)} 与 indices {len(idx)} 不符")
    if any(idx[i] >= idx[i + 1] for i in range(len(idx) - 1)):
        p.append("indices 非严格递增")
    if any((x < 0 or x >= run["n"]) for x in idx):
        p.append("存在越界索引")
    if any(not (0 <= v < M) for v in vs):
        p.append("first_hit_variant 存在越界值")

    nom, act, sv = run.get("hashes_nominal"), run.get("hashes_actual"), run.get("hashes_saved")
    if nom != run["n"] * M:
        p.append(f"hashes_nominal={nom} != n*m={run['n'] * M}")
    if None in (act, sv):
        p.append("缺少 hashes_actual/hashes_saved")
    else:
        if act + sv != nom:
            p.append(f"hashes_actual+saved={act + sv} != nominal={nom}")
        recon = sum(M - 1 - v for v in vs)
        if sv != recon:
            p.append(f"hashes_saved={sv} 与 Σ(m-1-v_first)={recon} 不符")
    if p:
        return p, None

    wall = run.get("wall_s")
    summary = {
        "x": tot, "hits_total": tot, "hits_saved": saved, "hits_dropped": dropped,
        "hashes_nominal": nom, "hashes_actual": act, "hashes_saved_reported": sv,
        "saved_reconstructed": sum(M - 1 - v for v in vs),
        "wall_s": wall,
        "ghs_actual": (act / wall / 1e9) if wall else None,
        "saved_fraction": (sv / nom) if nom else None,
        "mean_saved_per_hit": (sv / tot) if tot else None,
    }
    return [], summary


def main():
    run_path, prereg_path = sys.argv[1], sys.argv[2]
    rest = sys.argv[3:]
    dry = "--dry-run" in rest
    skip_seal = "--skip-seal" in rest
    manifest_path = _get_arg("--manifest", "results/s5_freeze_manifest.sha256")
    seal_path = _get_arg("--seal", "results/s5_SEAL.json")
    out_path = _get_arg("--out", "results/s5_result_v2.json")

    if os.path.basename(out_path) in PROTECTED:
        print("REFUSED: 输出路径指向冻结材料，拒绝写入")
        return 3

    if skip_seal:
        seal_rec = {"ok": None, "skipped": True,
                    "reasons": ["--skip-seal：未校验冻结链，本记录不可作为正式结论"]}
    else:
        seal_rec = L.verify_seal(prereg_path, manifest_path, seal_path)
        seal_rec["manifest"] = manifest_path
        seal_rec["seal"] = seal_path
        if not seal_rec["ok"]:
            json.dump({"status": "REFUSED_SEAL_MISMATCH", "reasons": seal_rec["reasons"],
                       "seal_check": seal_rec,
                       "run_sha256": L.sha256_file(run_path),
                       "prereg_sha256": L.sha256_file(prereg_path)},
                      open(out_path, "w"), indent=2, ensure_ascii=False)
            print("REFUSED (seal):", seal_rec["reasons"])
            return 4

    run = json.load(open(run_path))
    pre = json.load(open(prereg_path))
    fp = pre["frozen_params"]
    K, M = fp["k"], fp["m"]
    delta, alpha = fp["delta_bits"], fp["alpha_one_sided"]

    problems, meas = check_run_v2(run, fp, dry)
    if problems:
        json.dump({"status": "REFUSED_INPUT_INVALID", "reasons": problems,
                   "run": os.path.basename(run_path),
                   "run_sha256": L.sha256_file(run_path),
                   "seal_check": seal_rec},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED:", problems)
        return 3

    n = run["n"]
    X = meas["hits_total"]
    q0 = fp["q_m"] if "q_m" in fp else L.q_m(K, M)
    lam0 = n * q0

    reg_b = L.binom_pass_range(n, q0, delta, alpha)
    reg_p = L.pass_range(lam0, delta, alpha)
    tost = L.binom_tost(X, n, q0, delta, alpha)
    pois = L.decide(X, lam0, delta, alpha)
    region_verdict = bool(reg_b is not None and reg_b[0] <= X <= reg_b[1])
    if tost["equivalence_declared"] != region_verdict:
        json.dump({"status": "REFUSED_IMPLEMENTATION_DRIFT", "x": X,
                   "tost": tost, "region": reg_b},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: 单尾检验与接受域判定不一致")
        return 3
    if pois["equivalence_declared"] != tost["equivalence_declared"]:
        json.dump({"status": "REFUSED_MODEL_DISAGREEMENT", "x": X,
                   "binom": tost, "poisson": pois},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: Binomial 与 Poisson 判定不一致")
        return 3
    decl = pre.get("acceptance_region") or {}
    if decl.get("x_min") != reg_b[0] or decl.get("x_max") != reg_b[1]:
        json.dump({"status": "REFUSED_PREREG_REGION_MISMATCH",
                   "declared": decl, "computed": {"x_min": reg_b[0], "x_max": reg_b[1]}},
                  open(out_path, "w"), indent=2, ensure_ascii=False)
        print("REFUSED: 预注册接受域与实际不符")
        return 3

    dci = L.binom_delta_ci(X, n, q0, alpha)
    d_hat = L.delta_of_x(X, lam0) if X > 0 else None
    not_a_result = bool(dry or skip_seal)

    out = {
        "schema": 2,
        "dry_run": dry,
        "not_a_result": not_a_result,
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
            "analyzer": {"file": "s5_analyze_v2.py", "sha256": L.sha256_file(__file__)},
            "equiv_lib": {"file": "s5_equiv_lib.py", "sha256": L.sha256_file("s5_equiv_lib.py")},
        },
        "seal_check": seal_rec,
        "frozen": {"k": K, "m": M, "nbytes": fp["nbytes"], "n_batches": n, "q_m": q0,
                   "lambda_model": lam0, "delta_bits": delta, "alpha_one_sided": alpha},
        "observed": {"x": X, "hit_indices": run.get("indices", []),
                     "first_hit_variant": run.get("first_hit_variant", [])},
        "execution_measurement": meas,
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
        "decision": ("EQUIVALENCE_DECLARED" if tost["equivalence_declared"]
                     else "EQUIVALENCE_NOT_DECLARED"),
        "wording": (
            "本次判定只针对合成前缀谓词（k=40、固定盐、固定目标）下的随机搜索命中计数，"
            "不构成真实 PQB DER 谓词的安全性结论；吞吐量取自 hashes_actual，不是名义值。"
        ),
    }
    if not_a_result:
        out["decision"] = "DRY_RUN_ONLY" if dry else "NOT_A_RESULT_SEAL_SKIPPED"
    json.dump(out, open(out_path, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({"decision": out["decision"], "x": X,
                      "acceptance_region": out["primary_test_binomial"]["acceptance_region"],
                      "ghs_actual": meas["ghs_actual"]}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())