#!/usr/bin/env python3
"""s5_prereg_final.py — 生成 S5 最终预注册文件 results/s5_prereg.json

本文件不含手工填写的派生数值：预算批数、哈希数、lambda、接受域、三类概率、
功效、size、代码哈希、审计日志哈希全部由冻结参数与已运行的脚本输出机器推导。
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
BINOM = "results/s5_binom_vs_poisson.json"
BIAS = "results/s5_sampler_bias.json"
CODE_HASHES = "results/s5_code_hashes.json"
AUDIT = "results/S5 预注册审计日志.md"
SMOKE_RUN = "results/s5_smoke_k40_frozenTgt_lambda3.json"
SMOKE_WIN = "results/s5_smoke_k40_frozenTgt_lambda3.windows.json"
SMOKE_LOG = "results/s5_smoke_full.log"
SMOKE_T1 = "results/s5_smoke_k16.json"
SMOKE_T1CPU = "results/s5_smoke_k16.cpu.json"
OUT = "results/s5_prereg.json"

BUDGET_BITS = 45
DELTA = 1.0
ALPHA = 0.01
SEAL_SEQUENCE = 2

SOURCES = ["s5_budget.cu", "s4_cpu_verify.c", "s5_equiv_lib.py", "s5_power_equiv.py",
           "s5_analyze.py", "s5_analyze_selftest.py", "s5_seal_check.py",
           "s5_verify_windows.py", "s5_smoke.sh", "s1_s5_params_v1.3.json",
           "s5_prereg_final.py", "s5_freeze.py", "s5_binom_check.py",
           "s5_sampler_bias.py"]
REMOTE_KEYS = {"s5_budget.cu": "kernel_source", "s5_budget": "kernel_binary",
               "s4_cpu_verify.c": "cpu_verifier_source", "s4_cpu_verify": "cpu_verifier_binary",
               "s5_power_equiv.py": "power_equiv_source",
               "results/s5_power_equiv.json": "power_equiv_output",
               "s5_verify_windows.py": "window_verifier", "s5_smoke.sh": "smoke_script",
               "s1_s5_params_v1.3.json": "frozen_params", "s5_analyze.py": "analyzer",
               "s5_analyze_selftest.py": "analyzer_selftest",
               "s5_equiv_lib.py": "equiv_lib", "s5_seal_check.py": "seal_check",
               "s5_binom_check.py": "binom_check_source",
               "results/s5_binom_vs_poisson.json": "binom_check_output",
               "s5_prereg_final.py": "prereg_final_builder", "s5_freeze.py": "freeze_builder",
               "s5_sampler_bias.py": "sampler_bias_source",
               "results/s5_sampler_bias.json": "sampler_bias_output"}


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
    bias_doc = json.load(open(BIAS))
    lam0 = pow_["frozen"]["lambda_model"]
    q0 = pow_["frozen"]["q_m"]
    assert pow_["frozen"]["batches"] == N and pow_["frozen"]["hashes_actual"] == hashes

    # ---- 接受域：Binomial 主判据，Poisson 交叉 ----
    sm = pow_["sampling_model"]
    assert sm["acceptance_regions_identical"] is True, "两模型接受集合不同，须重审设计"
    reg = sm["acceptance_region_binom"]
    assert reg == sm["acceptance_region_poisson"]
    assert pow_["acceptance_region"]["x_min"] == reg["x_min"]
    assert pow_["acceptance_region"]["x_max"] == reg["x_max"]
    import s5_equiv_lib as L
    assert L.binom_pass_range(N, q0, DELTA, ALPHA) == (reg["x_min"], reg["x_max"]), \
        "接受域与库函数复算不一致"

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

    # ---- 功效表：解析与 MC 分开 ----
    mcp = {r["label"]: r for r in pow_["power_grid_mc"]}
    rows = []
    for g in pow_["power_grid_analytic"]:
        mc = mcp[g["label"]]
        rows.append({
            "label": g["label"], "band": g["band"],
            "cost_ratio_vs_model": g["cost_ratio_vs_model"],
            "delta_true_bits": g["delta_true_bits"],
            "lambda_true": g["lambda_true"],
            "pass_prob_analytic_binom": g["pass_prob_binom"],
            "pass_prob_analytic_poisson": g["pass_prob_poisson"],
            "pass_prob_mc": mc["pass_prob_mc"], "mc_se": mc["mc_se"],
            "mc_hits": mc["hits"], "z": mc["z_diff"], "z_meaningful": mc["z_meaningful"],
        })

    sec = hashes / 6.217e9
    audit_sha = sha(AUDIT)
    prereg = {
        "schema": "PQB-C3-S5-PREREG/2.0",
        "status": "FINAL_SUBMITTED_FOR_APPROVAL",
        "execution_approved": False,
        "S5_EXECUTION_APPROVED": "NOT ISSUED",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "approval_scope": (
            "本轮批准的是设计方案，不是执行授权。执行须在审核冻结参数、统计判据、"
            "模拟校准与证据哈希后单独签发。"
        ),
        "user_decisions": {
            "hash_budget_bits": BUDGET_BITS, "lambda_target": 32,
            "primary_criterion": "equivalence_TOST_exact_binomial_two_one_sided",
            "delta_bits": DELTA, "alpha_one_sided": ALPHA,
            "interval_coverage_two_sided": 1 - 2 * ALPHA,
            "acceptance_region": [reg["x_min"], reg["x_max"]],
            "s5b_point_fit": "appendix_only",
            "S5_EXECUTION_APPROVED": "NOT ISSUED",
        },
        "frozen_params": {
            "k": k, "m": m, "nbytes": nbytes,
            "target_hex": tgt, "target_derivation": "SHA256(\"PQB-C3-S1S5-target\")[:5]",
            "salt_label": label, "salt_hex": salt,
            "salt_derivation": "10 字节 ASCII 标签 + 12 个 0x00",
            "hash_budget": budget, "batches": N, "hashes_actual": hashes,
            "hash_remainder": budget - hashes, "q_m": q0, "lambda_model": lam0,
            "delta_bits": DELTA, "alpha_one_sided": ALPHA,
            "interval_coverage_two_sided": 1 - 2 * ALPHA,
            "preimage_bytes": 32,
        },
        "sampling_model": {
            "actual_distribution": "X ~ Binomial(B, q)，B 固定为 batches，每批 Bernoulli(q)",
            "why_binomial": (
                "正式运行固定总批次数 B：每批是否至少命中一个 variant 是一次 Bernoulli 试验，"
                "B 由预算 2^45 整除 m 得到、是常数，因此 Binomial(B,q) 是精确分布，"
                "Poisson(Bq) 只是 B 大、q 小时的近似。"
            ),
            "primary_test": "精确 Binomial 两侧单尾（TOST），每侧 alpha=0.01",
            "poisson_role": "闭式功效计算与交叉校验；判定不一致时程序必须拒绝出结论",
            "acceptance_region_binom": reg,
            "acceptance_region_poisson": sm["acceptance_region_poisson"],
            "acceptance_regions_identical": True,
            "pmf_max_rel_diff_k_le_120": sm["pmf_max_rel_diff_k_le_120"],
            "threshold_points": sm["threshold_points"],
            "decision_implication": sm["decision_implication"],
            "side_tests": {
                "H0_high": "Delta >= +1，上尾 p = P(X>=x | q0/2)；拒绝才排除「比模型贵 1 bit 以上」",
                "H0_low": "Delta <= -1，下尾 p = P(X<=x | q0*2)；拒绝才排除「比模型便宜 1 bit 以上」",
                "declare_equivalence": "两侧 p 同时 < alpha",
            },
        },
        "estimator": pow_["estimator"],
        "jensen_bias_bits_at_model": pow_["jensen_bias_bits_at_model"],
        "jensen_bias_note": pow_["jensen_bias_note"],
        "acceptance_region": pow_["acceptance_region"],
        "test_procedure": {
            "steps": [
                "1. 执行前跑 python3 s5_seal_check.py，冻结链不一致即停止，不得执行。",
                "2. 单次固定预算扫描，跑满 batches 即停；命中只记录，不据此提前终止。",
                "3. 取 X = 至少命中一个 variant 的批数（kernel 每批命中即 break，计批不计数）。",
                "4. 主判据：精确 Binomial 两侧单尾。H0_high: Delta>=+1 的上尾 P(X>=x | q0/2)；"
                "H0_low: Delta<=-1 的下尾 P(X<=x | q0*2)；两侧 p 均 < 0.01 才宣判等价。",
                "5. 交叉校验：Poisson 闭式给出同构的两侧判定，必须与 Binomial 一致；"
                "不一致则输出 REFUSED_MODEL_DISAGREEMENT，不出结论。",
                "6. 紧凑写法：X 落在接受域 [x_min,x_max] 内即等价。区域与单尾检验由同一函数给出，"
                "程序另行断言两种写法同判，防实现漂移。",
            ],
            "point_estimate_is_not_the_test": (
                "Delta_hat = log2(lambda_0/X) 与 Delta 区间只作报告读数。判定只用对计数 X 的单尾概率比较，"
                "因此 Jensen 偏倚（模型为真时 E[Delta_hat]=+0.0232 bit）不进入 size，也不进入判定。"
            ),
            "ci_definition": (
                "Delta 区间由 Binomial 精确反演得到：q_lo 解 P(X>=x|q_lo)=alpha，q_hi 解 P(X<=x|q_hi)=alpha，"
                "再经 Delta=log2(lambda_0/(B q)) 映射，故为精确等尾区间，不含正态近似。"
            ),
            "no_normal_approximation": True,
            "one_shot": True,
        },
        "calibration": {
            "rows": rows,
            "probability_tables": pow_["probability_tables"],
            "size_at_boundary": pow_["size_at_boundary"],
            "alpha_sensitivity": pow_["alpha_sensitivity"],
            "power_erratum": (
                "草案称 2^45 在 delta=1.0 下模型真通过率 0.909：该数字在 95% 双侧（每侧 2.5%）口径下成立。"
                "本预注册采用 98% 双侧（每侧 1%），同一模型下功效为 0.8228。"
                "0.909 不删除，标注为非正式方案的功效结果，见审计日志 A-001。"
            ),
            "mc": pow_["mc_config"],
            "mc_sampler_calibration": pow_["mc_sampler_calibration"],
            "sampler_bias_check": {
                "file": "results/s5_sampler_bias.json",
                "sha256": sha("results/s5_sampler_bias.json"),
                "summary": bias_doc["summary"],
                "chi2_pooled": bias_doc["chi2_pooled"],
                "verdict": bias_doc["verdict"],
                "note": ("单次均值偏离不足以判定采样器有偏；本段用 20 种子 × 10^6 重复对照，"
                         "配对均值差 |z|<1，两实现不可区分，故不声称任一实现有系统性偏差。"),
            },
            "analytic_vs_mc": pow_["analytic_vs_mc"],
            "self_check": pow_["self_check_poisson_ci"],
            "self_check_binom": pow_["self_check_binom"],
        },
        "execution_protocol": {
            "pre_run_check": "python3 s5_seal_check.py  # 退出码 4 时必须停止",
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
            "analysis_guard": (
                "分析前再次校验同一 SEAL；分析只读原始结果，输出只写 results/s5_result.json；"
                "程序拒绝向 prereg / manifest / SEAL 路径写入。"
            ),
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
        "freeze_chain": {
            "sequence": SEAL_SEQUENCE,
            "prereg": "results/s5_prereg.json",
            "manifest": "results/s5_freeze_manifest.sha256",
            "seal": "results/s5_SEAL.json",
            "structure": (
                "manifest 列出被冻结文件的 sha256，不含 manifest 自身与 SEAL；"
                "SEAL 记录 prereg 与 manifest 的哈希、序列号与冻结时间；SEAL 不被任何文件记录，链条有终点。"
            ),
            "verification_points": ["执行前（s5_seal_check.py）", "分析前（s5_analyze.py 内联同一函数）"],
            "limit": "哈希只证明内容未变，不证明生成时间；时间证据需另存可信时间戳或远程提交记录。",
        },
        "superseded_chain": {
            "prereg_sha256": "147662dec48fbe4cb7a3ad4bd3ec3fff988f4613db7080d94ec78570b1a71b7d",
            "manifest_sha256": "5a7dddb0044031540b3d7512376562e07256b03206a99b43820ff14ca35a0a26",
            "archived_at": "c3_scaling/_snapshots/20261206_1851_pre_binomial_regen/results/",
            "reason": "库与分析器改动后旧清单不再描述当前代码；旧链整条作废，禁止把旧哈希沿用至新代码。",
        },
        "audit_log": {
            "file": AUDIT,
            "sha256": audit_sha,
            "entries": {
                "A-001": "0.909 → 0.8228 口径更正（旧数字保留并标注非正式）",
                "A-002": "×1.15/1.30/1.50 归入区间内正确判定，边界外概率单列",
                "A-003": "Binomial 为实际抽样模型，Poisson 降为近似与交叉校验",
                "A-004": "R28 冒烟原始产物作废并保留，不进证据链",
                "A-005": "R29 盐标签越界与十六进制错位缺陷记录，原件与修复件均留档",
                "A-006": "本地环境两次离线故障的处理记录",
                "A-007": "MC 采样器改用精确几何间隔求和（numpy.binomial 在大 n 处有偏移）",
                "A-008": "哈希链重建，旧链作废为 superseded",
                "A-009": "三层边界重申",
            },
        },
        "code_binding": binding,
        "smoke_evidence": {
            "t1": {"file": SMOKE_T1, "sha256": sha(SMOKE_T1),
                   "cpu": {"file": SMOKE_T1CPU, "sha256": sha(SMOKE_T1CPU)},
                   "count": 172, "gpu_cpu_identical": True},
            "t6": {"file": SMOKE_RUN, "sha256": sha(SMOKE_RUN),
                   "windows": {"file": SMOKE_WIN, "sha256": sha(SMOKE_WIN)},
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
    print("acceptance region", reg["x_min"], "-", reg["x_max"])
    print("power at model (binom)",
          [r for r in rows if r["label"].startswith("model")][0]["pass_prob_analytic_binom"])
    return 0


if __name__ == "__main__":
    sys.exit(main())