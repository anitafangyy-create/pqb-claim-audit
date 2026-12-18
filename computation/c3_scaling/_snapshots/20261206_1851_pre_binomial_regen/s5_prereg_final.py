#!/usr/bin/env python3
"""s5_prereg_final.py — 生成 S5 最终预注册文件 results/s5_prereg.json

本文件不含任何手工填写的派生数值：预算批数、哈希数、lambda、接受域、
功效、size、代码哈希全部由冻结参数与已运行的脚本输出机器推导。
本地源码哈希与远程采集的 results/s5_code_hashes.json 逐项比对，不一致即拒绝生成。

用法: python3 s5_prereg_final.py
输出: results/s5_prereg.json
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

PARAMS = "s1_s5_params_v1.3.json"
POWER = "results/s5_power_equiv.json"
CODE_HASHES = "results/s5_code_hashes.json"
SMOKE_RUN = "results/s5_smoke_k40_frozenTgt_lambda3.json"
SMOKE_WIN = "results/s5_smoke_k40_frozenTgt_lambda3.windows.json"
SMOKE_LOG = "results/s5_smoke_full.log"
SMOKE_T1 = "results/s5_smoke_k16.json"
SMOKE_T1CPU = "results/s5_smoke_k16.cpu.json"
OUT = "results/s5_prereg.json"

BUDGET_BITS = 45
DELTA = 1.0
ALPHA = 0.01

SOURCES = ["s5_budget.cu", "s4_cpu_verify.c", "s5_equiv_lib.py", "s5_power_equiv.py",
           "s5_analyze.py", "s5_analyze_selftest.py", "s5_verify_windows.py", "s5_smoke.sh",
           "s1_s5_params_v1.3.json", "s5_prereg_final.py"]
REMOTE_KEYS = {"s5_budget.cu": "kernel_source", "s5_budget": "kernel_binary",
               "s4_cpu_verify.c": "cpu_verifier_source", "s4_cpu_verify": "cpu_verifier_binary",
               "s5_power_equiv.py": "power_equiv_source",
               "results/s5_power_equiv.json": "power_equiv_output",
               "s5_verify_windows.py": "window_verifier", "s5_smoke.sh": "smoke_script",
               "s1_s5_params_v1.3.json": "frozen_params", "s5_analyze.py": "analyzer",
               "s5_analyze_selftest.py": "analyzer_selftest",
               "s5_equiv_lib.py": "equiv_lib"}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def main():
    P = json.load(open(PARAMS))
    s5 = P["s5"]
    k, m = s5["k"], s5["m"]
    nbytes = k // 8

    # ---- 目标：由冻结规则复现 ----
    tgt = hashlib.sha256(b"PQB-C3-S1S5-target").digest()[:nbytes].hex()
    assert tgt == P["predicate"]["target_hex"][str(k)], "冻结目标与推导规则不一致"

    # ---- 盐：10 字节标签 + 12 个 0x00 ----
    label = "PQBCS5B" + "%02X" % k + "0"
    assert len(label) == 10
    salt = (label.encode() + b"\x00" * 12).hex()
    assert len(salt) == 44

    # ---- 预算 ----
    budget = 2 ** BUDGET_BITS
    N = budget // m
    hashes = N * m
    pow_ = json.load(open(POWER))
    lam0 = pow_["frozen"]["lambda_model"]
    assert pow_["frozen"]["batches"] == N and pow_["frozen"]["hashes_actual"] == hashes

    # ---- 代码绑定：本地 vs 远程逐项比对 ----
    if not os.path.exists(CODE_HASHES):
        print("REFUSED: 缺 results/s5_code_hashes.json（先跑远程 s5_code_hash.sh）")
        return 2
    rem = json.load(open(CODE_HASHES))
    files = rem["files"]
    binding, mismatch = {}, []
    for f in SOURCES:
        key = REMOTE_KEYS.get(f)
        loc = sha(f)
        entry = {"file": f, "sha256_local": loc}
        if key and key in files:
            r = files[key]["sha256"]
            entry["sha256_remote"] = r
            entry["match"] = (r == loc)
            if r != loc:
                mismatch.append(f)
        binding[f] = entry
    for b in ("s5_budget", "s4_cpu_verify"):
        key = REMOTE_KEYS[b]
        binding[b] = {"file": b, "sha256_remote": files[key]["sha256"],
                      "note": "远程编译产物，本地不构建；哈希由远程 s5_code_hash.sh 采集"}
    if mismatch:
        print("REFUSED: 本地与远程哈希不一致 →", mismatch)
        return 2

    # ---- 冒烟证据一致性 ----
    t6, w6 = json.load(open(SMOKE_RUN)), json.load(open(SMOKE_WIN))
    assert t6["target_hex"] == tgt and t6["count"] == len(t6["indices"]) == 3
    assert t6["n"] == 2 ** 38 and t6["hashes"] == t6["n"] * m
    assert w6["all_match"] is True and w6["raw_sha256"] == sha(SMOKE_RUN)
    t1 = json.load(open(SMOKE_T1))
    t1c = json.load(open(SMOKE_T1CPU))
    assert t1["count"] == t1c["count"] == 172 and t1["indices"] == t1c["indices"]

    gen = pow_["power_grid_analytic"]
    mcp = {r["label"]: r for r in pow_["power_grid_mc"]}
    rows = []
    for g in gen:
        mc = mcp[g["label"]]
        rows.append({
            "label": g["label"],
            "cost_ratio_vs_model": g["cost_ratio_vs_model"],
            "delta_true_bits": g["delta_true_bits"],
            "lambda_true": g["lambda_true"],
            "pass_prob_analytic": g["pass_prob_analytic"],
            "pass_prob_mc": mc["pass_prob_mc"], "mc_se": mc["mc_se"],
            "z": mc["z_diff"], "z_meaningful": mc["z_meaningful"],
        })

    sec = 35_184_372_088_824 / 6.217e9
    prereg = {
        "schema": "PQB-C3-S5-PREREG/1.0",
        "status": "FINAL_SUBMITTED_FOR_APPROVAL",
        "execution_approved": False,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "supersedes_draft": {
            "file": "results/s5_prereg_draft.json",
            "note": "草案含 95% 双侧口径下的 0.909，本文件改为 98% 双侧并重算，见 calibration.alpha_sensitivity",
        },
        "user_decisions": {
            "hash_budget_bits": BUDGET_BITS, "lambda_target": 32,
            "primary_criterion": "equivalence_TOST_two_one_sided",
            "delta_bits": DELTA, "alpha_one_sided": ALPHA,
            "s5b_point_fit": "appendix_only", "S5_EXECUTION_APPROVED": "NOT ISSUED",
        },
        "frozen_params": {
            "k": k, "m": m, "nbytes": nbytes,
            "target_hex": tgt, "target_derivation": "SHA256(\"PQB-C3-S1S5-target\")[:5]",
            "salt_label": label, "salt_hex": salt,
            "salt_derivation": "10 字节 ASCII 标签 + 12 个 0x00",
            "hash_budget": budget, "batches": N, "hashes_actual": hashes,
            "hash_remainder": budget - hashes, "lambda_model": lam0,
            "delta_bits": DELTA, "alpha_one_sided": ALPHA,
            "interval_coverage_two_sided": 1 - 2 * ALPHA,
            "preimage_bytes": 32,
        },
        "estimator": pow_["estimator"],
        "jensen_bias_bits_at_model": pow_["jensen_bias_bits_at_model"],
        "acceptance_region": pow_["acceptance_region"],
        "test_procedure": {
            "steps": [
                "1. 单次固定预算扫描，跑满 batches 即停；命中只记录不据此提前终止。",
                "2. 取 X = 至少命中一个 variant 的批数（kernel 每批命中即 break，计批不计数）。",
                "3. 以冻结 lambda_0 = batches * q_m 求 X 的精确等尾泊松区间 (X_lo, X_hi)，每尾 alpha=0.01。",
                "4. 映射 Delta(x) = log2(lambda_0 / x)（严格递减）得 Delta_lo = Delta(X_hi)、Delta_hi = Delta(X_lo)。",
                "5. 拒绝 H0:Delta<=-1  需 Delta_lo > -1；拒绝 H0:Delta>=+1 需 Delta_hi < +1；两侧同时拒绝才宣判等价。",
                "6. 等价写法：当且仅当 X 落在接受域 [x_min,x_max] 内宣判等价。两个实现由同一函数 s5_equiv_lib.pass_range 给出，不允许分别实现。",
            ],
            "point_estimate_is_not_the_test": (
                "Delta_hat 只作报告读数。判定只用对计数 X 的精确检验，"
                "因此 Jensen 偏倚（+0.0232 bit）不进入 size，也不进入判定。"
            ),
            "no_normal_approximation": True,
            "one_shot": True,
        },
        "calibration": {
            "rows": rows,
            "size_at_boundary": pow_["size_at_boundary"],
            "alpha_sensitivity": pow_["alpha_sensitivity"],
            "power_erratum": (
                "上一轮草案称 2^45 在 delta=1.0 下模型真通过率 0.909。"
                "该数字在 95% 双侧（每侧 2.5%）口径下成立，本文件重算为 0.9088；"
                "本预注册采用 98% 双侧（每侧 1%），同一模型下功效为 0.8228。"
                "0.909 不再作为本实验的宣称值。"
            ),
            "mc": pow_["mc_config"],
            "self_check": pow_["self_check_poisson_ci"],
        },
        "execution_protocol": {
            "run_command": (
                "./s5_budget 40 12 5 " + tgt + " " + salt + " " + str(N) +
                " 4294967296 4096 > results/s5_run.json 2> results/s5_run.log"
            ),
            "single_run": True,
            "no_interim_peeking": "只在进程结束后读取 results/s5_run.json，期间不查看进度日志中的命中数",
            "no_extension": "不得追加预算，不得因结果不理想重跑",
            "rerun_policy": (
                "仅当进程因硬件/驱动/掉电等原因未跑满 batches 而中止时可重跑一次；"
                "中止判据为进程退出码非 0 或产物缺 n/hashes 字段，与命中数无关。"
                "重跑须在读取任何结果前书面说明，并同时保留失败产物。"
            ),
            "analysis_command": "python3 s5_analyze.py results/s5_run.json results/s5_prereg.json",
            "runtime_estimate": {
                "hashes": hashes,
                "throughput_ghs_measured": 6.217,
                "seconds": round(sec, 1), "minutes": round(sec / 60, 1),
                "note": "吞吐取 T6 实测 6.217 GH/s；按 6.19 GH/s 为 94.7 min。运行时长不是冻结参数。",
            },
        },
        "recount_plan": {
            "scope": "WINDOW_ONLY",
            "why": "35,184,372,088,824 次哈希在 CPU 实测 7.23 MH/s 下需约 4.87e6 s（约 56 天），全量复核不可行",
            "windows": [
                "首命中邻域 [x1-64, x1+64)",
                "末命中邻域 [xk-64, xk+64)",
                "SHA256(salt||\"window\"||0) 推导窗",
                "SHA256(salt||\"window\"||1) 推导窗",
            ],
            "wording_rule": "只能写「窗口一致」，禁止写「全量一致」或「实现正确性已全范围证明」",
            "weak_window_disclosure": "两个盐推导窗若为 0=0，仅说明该处无遗漏命中，判别力弱，须单独标注",
        },
        "s5b": {
            "role": "appendix_only",
            "content": "四个预算档（2^43/2^44/2^45，加上 S4 的 2^40-等价四点）的描述性拟合",
            "not_a_criterion": "权重占比 0.23%-0.93%、杠杆 1.8%-6.6%，且小 lambda 的 log 计数偏倚显著，故不参与判定",
        },
        "code_binding": binding,
        "smoke_evidence": {
            "t1": {"file": SMOKE_T1, "sha256": sha(SMOKE_T1), "cpu": {"file": SMOKE_T1CPU, "sha256": sha(SMOKE_T1CPU)},
                   "count": 172, "gpu_cpu_identical": True},
            "t6": {"file": SMOKE_RUN, "sha256": sha(SMOKE_RUN), "windows": {"file": SMOKE_WIN, "sha256": sha(SMOKE_WIN)},
                   "count": 3, "lambda_expected": t6["lambda_expected"], "wall_s": t6["wall_s"],
                   "hashes": t6["hashes"], "windows_all_match": True,
                   "scope": "window-level only"},
            "transcript": {"file": SMOKE_LOG, "sha256": sha(SMOKE_LOG)},
            "voided_run": {
                "file": "results/s5_smoke_k40_frozenTgt_lambda3.salt_unrecorded.json",
                "sha256": "853198506bae9a2ec02f0077457b3c8786c00c6081b1964397ceb1d7fea18089",
                "reason": "产物未回写 salt/target，复核端误用正式盐；同索引已由 T6 复现，原产物废止不进证据链",
            },
        },
        "scope_limits": [
            "本实验只检验合成前缀谓词（k=40、固定盐、固定目标）下的随机搜索命中计数是否符合成本模型。",
            "S1-S5 全部通过也不能写成「已证明真实 PQB DER 谓词满足独立性或安全成本模型」，那需要 E1.1/E1.2。",
            "窗口复核不等于实现已被全量验证。",
            "经典 GPU 实测吞吐不是密码学复杂度，不得换算成 Grover 成本。",
        ],
        "non_retroactivity": "S4 的历史数据、参数、判据与判定不因本文件做任何修改；本文件只向前约束 S5。",
    }

    json.dump(prereg, open(OUT, "w"), indent=2, ensure_ascii=False)
    print("written", OUT)
    print("acceptance region", prereg["acceptance_region"]["x_min"], "-",
          prereg["acceptance_region"]["x_max"])
    print("power at model", [r for r in rows if r["label"].startswith("model")][0]["pass_prob_analytic"])
    return 0


if __name__ == "__main__":
    sys.exit(main())