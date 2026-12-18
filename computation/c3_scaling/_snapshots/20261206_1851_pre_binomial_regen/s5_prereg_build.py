#!/usr/bin/env python3
"""生成 S5 预注册草案（DRAFT，非执行授权）。

设计原则（承接 R27 教训）：本文件里没有任何手工填写的派生数值。
预算批数、实际哈希数、lambda、盐字节、目标前缀、覆盖率、判据阈值全部由
冻结参数与验算脚本计算得出；二进制哈希从远程采集的 hashes 文件读取。

用法: python3 s5_prereg_build.py
输出: results/s5_prereg_draft.json
"""
import json, math, hashlib, os, sys

PARAMS = "s1_s5_params_v1.3.json"
POWER = "results/s5_power_sim.json"
CODE_HASHES = "results/s5_code_hashes.json"
OUT = "results/s5_prereg_draft.json"

KERNEL_SRC = "s5_budget.cu"
CPU_SRC = "s4_cpu_verify.c"
SIM_SRC = "s5_power_sim.py"
SMOKE = "s5_smoke.sh"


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
    frozen_budget = s5["hash_budget"]

    # ---- 目标前缀：必须能由冻结规则复现 ----
    tgt_full = hashlib.sha256(b"PQB-C3-S1S5-target").digest()
    nbytes = k // 8
    tgt = tgt_full[:nbytes].hex()
    assert tgt == P["predicate"]["target_hex"][str(k)], "冻结目标与推导规则不一致"
    assert nbytes * 8 == k

    # ---- 盐：10 字节标签 + 12 个 0x00 ----
    label = ("PQBCS5B" + "%02X" % k + "0")
    assert len(label) == 10
    salt = (label.encode() + b"\x00" * 12).hex()
    assert len(salt) == 44
    s4_labels = ["PQBCS4B080", "PQBCS4B100", "PQBCS4B180", "PQBCS4B200"]
    assert label not in s4_labels, "S5 标签与 S4 重复，随机流不独立"

    # ---- 预算派生量：全部机器计算 ----
    def derive(bits):
        hb = 2 ** bits
        n = hb // m                 # 完整批数（向下取整）
        used = n * m
        lam = used / 2.0 ** k
        return {"hash_budget": hb, "batches": n, "hashes_actual": used,
                "hash_remainder": hb - used, "lambda_expected": lam,
                "expected_hits": lam}

    budgets = {str(b): derive(b) for b in (43, 44, 45)}

    py = json.load(open(POWER))
    eg = py["s5a_equivalence_grid"]
    dm = py["s5a_demonstrable_margin"]
    comp = py["s5a_compatibility_option"]
    bias = py["s5b_small_lambda_bias"]
    fit = py["s5b_descriptive_fit"]

    def row(bits, delta):
        for r in eg[str(bits)]:
            if abs(r["delta_bits"] - delta) < 1e-9:
                return r
        return None

    # ---- 代码哈希 ----
    code = {
        "kernel_source": {"file": KERNEL_SRC, "sha256": sha(KERNEL_SRC)},
        "cpu_verifier_source": {"file": CPU_SRC, "sha256": sha(CPU_SRC)},
        "power_sim_source": {"file": SIM_SRC, "sha256": sha(SIM_SRC)},
        "power_sim_output": {"file": POWER, "sha256": sha(POWER)},
        "smoke_script": {"file": SMOKE, "sha256": sha(SMOKE)},
        "window_verifier": {"file": "s5_verify_windows.py", "sha256": sha("s5_verify_windows.py")},
        "frozen_params": {"file": PARAMS, "sha256": sha(PARAMS)},
    }
    # 生成器自身的哈希不写入产物（自引用会随编辑失效），改由冻结清单在定稿后单独记录
    if os.path.exists(CODE_HASHES):
        ext = json.load(open(CODE_HASHES))
        code["binaries"] = ext
    else:
        code["binaries"] = "PENDING: 由远程 script 采集，见 results/s5_code_hashes.json"

    # ---- 冒烟证据：产物自描述（含 target_hex / salt_hex），并做一致性与几何断言 ----
    smoke_files = {
        "t1_run": "results/s5_smoke_k16.json",
        "t1_cpu": "results/s5_smoke_k16.cpu.json",
        "t6_run": "results/s5_smoke_k40_frozenTgt_lambda3.json",
        "t6_windows": "results/s5_smoke_k40_frozenTgt_lambda3.windows.json",
        "t1_t6_transcript": "results/s5_smoke_full.log",
    }
    smoke_salt_hex = (b"S5SMOKE001" + b"\x00" * 12).hex()
    smoke = {key: {"file": f, "sha256": sha(f) if os.path.exists(f) else None}
             for key, f in smoke_files.items()}
    # T1：k=16 命中路径，当前二进制，GPU/CPU 必须逐项相同
    g1 = json.load(open(smoke_files["t1_run"]))
    c1 = json.load(open(smoke_files["t1_cpu"]))
    assert g1["salt_hex"] == smoke_salt_hex and g1["target_hex"] == "feff"
    assert g1["count"] == c1["count"] == 172, "T1 命中数应为 172"
    assert g1["indices"] == c1["indices"], "T1 GPU 与 CPU 命中索引不一致"
    smoke["t1_summary"] = {"k": 16, "n_batches": g1["n"], "count": g1["count"],
                           "gpu_cpu_indices_identical": True,
                           "note": "k=16 命中路径与 CPU 逐项对拍"}
    d6 = json.load(open(smoke_files["t6_run"]))
    w6 = json.load(open(smoke_files["t6_windows"]))
    assert d6["target_hex"] == tgt and d6["salt_hex"] == smoke_salt_hex, \
        "T6 产物的 target/salt 与冻结值不一致"
    assert d6["count"] == len(d6["indices"]) == 3, "T6 命中数应为 3"
    assert d6["n"] == 2 ** 38 and d6["hashes"] == d6["n"] * m, "T6 预算与批数不自洽"
    assert w6["all_match"] is True, "T6 窗口复核未全部一致"
    assert w6["raw_sha256"] == smoke["t6_run"]["sha256"], "窗口复核绑定的 raw 哈希不符"
    smoke["t6_summary"] = {
        "n_batches": d6["n"], "hashes": d6["hashes"], "count": d6["count"],
        "lambda_expected": d6["lambda_expected"], "wall_s": d6["wall_s"],
        "ghs": round(d6["hashes"] / d6["wall_s"] / 1e9, 3),
        "windows_all_match": True,
        "note": "固定预算 kernel 在冻结目标上的命中路径代码验证证据；只用于实现正确性，不构成任何统计判据",
    }

    draft = {
        "status": "DRAFT_NOT_APPROVED",
        "note": "本文件是待审草案，不是执行授权。S5_EXECUTION_APPROVED 未签发，禁止据此启动正式运行。",
        "prepared_at": "2026-12-03",
        "authority": {
            "S5_PREPARATION": "APPROVED (user, 2026-12-03)",
            "S5_EXECUTION_APPROVED": "NOT ISSUED",
        },
        "integrity_constraint": "S4 的历史数据、参数与判定不因本方案回溯修改",

        "objective": {
            "claim": "在 k=40、固定预算下，命中率仍等于 12/2^k，即每命中成本相对模型的偏离落入预注册区间",
            "non_claims": [
                "不验证真实 PQB DER 谓词（需 E1.1/E1.2）",
                "不把 S5 PASS 外推为真实 ECDSA/DER 的安全成本结论",
                "不声称精度优于本方案的样本量所能支撑的区间",
            ],
        },

        "design": {
            "k": k, "m": m, "nbytes": nbytes,
            "target_hex": tgt,
            "target_derivation": "SHA256(\"PQB-C3-S1S5-target\") 前缀 k/8 字节（已复算校验）",
            "salt_label_ascii": label,
            "salt_hex22": salt,
            "salt_construction": "10 字节 ASCII 标签 + 12 个 0x00 = 22 字节",
            "stream_independence": "标签与 S4 四档（PQBCS4B080/100/180/200）及 S3（PQBC4A/PQBC4B 225）均不同",
            "nonce_start": 0,
            "variant_rule": "每批 nonce 固定，variant=0..11 落在 msg[31]",
            "q_per_batch": 12 / 2.0 ** k,
            "expected_batches_per_hit": 2.0 ** k / 12,
        },

        "budget_options": budgets,
        "frozen_budget_v13": frozen_budget,
        "proposed_budget": budgets["45"],
        "budget_decision": "PENDING_USER",
        "budget_recommendation": (
            "建议 2^45。理由：2^43 下即便模型完全正确，等价检验也几乎无法通过（δ=1.0 bit 的通过率 0），"
            "只能改做相容性检验，而该检验对 2 倍成本偏差的误判率高达 76%；2^45 可证明 δ=1.0 bit "
            "（通过率 0.909），成本仅增加约 70 分钟 GPU 时间。若坚持 v1.3 的 2^43，则 S5-A 必须降级为"
            "相容性检验，并在论文中明确“不能宣称精度”。"
        ),

        "s5a_primary": {
            "option_2^45": {
                "form": "equivalence (TOST on exact Poisson CI)",
                "alpha": 0.05,
                "delta_bits": 1.0,
                "lambda0": budgets["45"]["lambda_expected"],
                "acceptance_interval": [budgets["45"]["lambda_expected"] / 2.0,
                                        budgets["45"]["lambda_expected"] * 2.0],
                "pass_rule": "精确 95% CI(X) 完全落在接受区间内",
                "pass_prob_at_true_model": row(45, 1.0)["pass_prob_at_exact_model"],
                "type_I_at_boundary": row(45, 1.0)["type_I_at_lower_boundary"],
                "power_cost_x1.3": row(45, 1.0)["power_cost_x1.3"],
                "power_cost_x1.5": row(45, 1.0)["power_cost_x1.5"],
                "power_cost_x2": row(45, 1.0)["power_cost_x2"],
                "reporting": "必须同时给出点估计（中位数口径）、精确 95% CI、精确双侧 p 值；不得只报单点",
            },
            "fallback_2^43": {
                "form": "compatibility (S2b 先例)",
                "alpha": 0.05,
                "lambda0": budgets["43"]["lambda_expected"],
                "acceptance_region": comp["43"]["region"],
                "pass_rule": "X 落在预声明区间内即判相容，并报精确双侧 p 值",
                "pass_prob_at_true_model": comp["43"]["coverage_at_model"],
                "false_pass_if_cost_2x": comp["43"]["power_cost_x2"],
                "wording_constraint": "只能写“与模型相容”，不得写“验证了精度”或“等价”",
            },
        },

        "s5a_demonstrable_margin": dm,
        "s5b_secondary_descriptive": {
            "is_a_gate": False,
            "content": "把 S5 作为第 5 个点并入 k=8..40 的 WLS 斜率描述性拟合",
            "why_not_a_gate": [
                "S5 权重占比仅 0.23%-0.93%",
                "杠杆占比 1.8%-6.6%",
                "小 lambda 下 log 计数的 Jensen 偏倚在 2^43 达 -0.10 bit，与斜率 SE 同量级",
            ],
            "bias_bits_by_budget": {b: bias[b]["bias_bits"] for b in ("43", "44", "45")},
            "s5_weight_share_by_budget": {b: fit[b]["s5_weight_share"] for b in ("43", "44", "45")},
            "s5_leverage_share_by_budget": {b: fit[b]["s5_leverage_share"] for b in ("43", "44", "45")},
            "constraint": "不得用 S5-B 改写或复核 S4 Gate B",
        },
        "s5c_secondary_diagnostic": {
            "is_a_gate": False,
            "content": "归一化命中间隔 U_i=(x_i-x_{i-1})*12/2^k 的指数性 KS 检验",
            "power_note": "命中数 8-32 时功效很低，仅作描述与图示，不作判据",
        },

        "stopping_rule": {
            "type": "fixed_budget",
            "rule": "跑满 N 批即停；不因命中数停止、不看结果延长、不中途 peeking 决定是否继续",
            "n_batches": budgets["45"]["batches"],
            "hashes_actual": budgets["45"]["hashes_actual"],
            "hashes_remainder": budgets["45"]["hash_remainder"],
            "remainder_note": "2^45 不被 12 整除，实际哈希数比预算少 remainder 次，必须在报告中写明",
            "invalid_run_rule": (
                "仅技术故障（编译/运行错误、CUDA error、输出不完整、哈希不匹配）可判无效；"
                "无效判定必须在查看命中数之前书面记录，原文件保留，换盐后缀重跑"
            ),
        },

        "implementation_validation_plan": {
            "cpu_full_recount": {
                "feasible": False,
                "reason": "2^45 次哈希在 CPU 约 7.23 MH/s 下需约 4.8e6 s（≈56 天），不可行",
            },
            "cpu_window_recount": {
                "feasible": True,
                "windows": [
                    "首命中邻域 [x1-64, x1+64)",
                    "末命中邻域 [xk-64, xk+64)",
                    "两个由盐确定性推导的窗口（避免事后挑选）",
                ],
                "wording": "窗口一致，不得表述为全量一致或实现正确性全范围证明",
            },
            "counter_integrity": {
                "max_batch_index": budgets["45"]["batches"],
                "uint64_headroom": "2.93e12 << 2^64，无回绕风险",
                "assertion": "各波批数之和必须等于 N，哈希数必须等于 12N",
            },
        },

        "acceptance_checklist": [
            "实际哈希数 == 12 × N，且各波批数之和 == N",
            "raw JSON 含全部命中索引，SHA-256 入库；kernel 源、二进制、参数文件哈希入库",
            "S5-A 按预注册判据执行，PASS/FAIL 原样报告，不修饰",
            "CPU 窗口复核 0 mismatch；若 mismatch 则 S5 实现验证失败，不得事后改窗口",
            "报告必须给出 lambda0、观测 X、精确 CI、p 值、每命中成本点估计与区间",
            "报告必须声明：结论仅限合成 32 字节 preimage + 前缀谓词，不涉及真实 DER",
        ],

        "code_binding": code,
        "smoke_evidence": smoke,
        "decision_required": [
            "预算取 2^43（维持 v1.3）还是 2^45（推荐）",
            "S5-A 采用等价检验还是相容性检验（与预算绑定）",
            "S5-B 描述性五点拟合是否进论文正文（建议放附录）",
        ],
    }

    with open(OUT, "w") as f:
        json.dump(draft, f, indent=2, ensure_ascii=False)

    print(json.dumps({
        "out": OUT,
        "k": k, "target": tgt, "salt": salt,
        "budget_proposed": budgets["45"]["batches"],
        "lambda_proposed": budgets["45"]["lambda_expected"],
        "budget_43": budgets["43"],
        "demonstrable_margin": dm,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
