#!/usr/bin/env python3
"""s5_prereg_v3_draft_v2r2_1.py — 生成 S5 序号 3 的 prereg 草案（R2.2.1 版，不是冻结件）

原则：
  1. 统计口径一律从已冻结的序号 2 prereg 原样复制，并逐块断言相等；草案只改字段命名与计量规则。
  2. hashes_actual / hashes_saved 在 prereg 里是"定义 + 测量规则"，不填运行结果。
  3. 176 只作为期望节省量出现，明确标注"非实测值"。
  4. 不写任何冻结材料；输出 status=DRAFT_FOR_REVIEW，execution_approved=false。
  5. q_m 沿用序号 2 的一阶近似值，另以 q_m_definition / q_m_approximation_note /
     q_m_exact_check 三字段把"数学定义"与"冻结数值"分开陈述（R2.2.1 裁定）。

输出：results/s5_prereg_v3_draft.json
"""
import datetime
import math
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "results/s5_prereg.json")
OUT = os.path.join(HERE, "results/s5_prereg_v3_draft.json")

COPY_BLOCKS = ("sampling_model", "estimator", "jensen_bias_bits_at_model", "jensen_bias_note",
               "acceptance_region", "test_procedure", "calibration", "s5b", "recount_plan",
               "scope_limits", "non_retroactivity", "user_decisions", "approval_scope")


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _binary_sha():
    """远程编译产物的 SHA-256；未编译或源码已改但未重编译时写 PENDING_RECOMPILE，不猜、不沿用旧值。"""
    p = os.path.join(HERE, "results/s5_binary_v2r2_1.sha256")
    try:
        with open(p, "r", encoding="utf-8") as f:
            return f.read().split()[0]
    except OSError:
        return "PENDING_COMPILE"


def main():
    src = json.load(open(SRC))
    fp0 = src["frozen_params"]
    B, M, K = fp0["batches"], fp0["m"], fp0["k"]

    nominal = B * M
    assert fp0["hashes_actual"] == nominal, "序号 2 的 hashes_actual 应等于 B*M"
    assert fp0["hash_budget"] == 1 << 45 and fp0["hash_remainder"] == 8

    fp = {}
    for k, v in fp0.items():
        if k == "hashes_actual":
            continue
        fp[k] = v
    # 按审核方给的定义重排：计划值在前，运行值只留定义
    fp["hashes_nominal"] = nominal
    fp["hashes_nominal_formula"] = "B * M = 2932031007402 * 12"
    fp["hashes_actual"] = None          # 运行后由 GPU 计数填充
    fp["hashes_saved"] = None           # 运行后由 GPU 计数填充
    fp["notice"] = ("hashes_actual / hashes_saved 在此处为占位：字段含义见 measurement_rules，"
                    "不得在任何文档中把期望节省量 176 写入这两个字段。")

    # q_m：数值不动（序号 2 冻结），另以三个字段把定义/近似/校验口径写清楚
    q_approx = fp0["q_m"]
    # 必须用数值稳定式：1-(1-2^-K)**M 在 double 下会舍掉二阶项，结果与一阶近似逐位相同
    q_exact = -math.expm1(M * math.log1p(-2.0 ** -K))
    rel = abs(q_approx - q_exact) / q_exact
    fp["q_m_definition"] = "q_m = 1 - (1 - 2^-k)^m（单批次至少出现一次命中的概率；数学定义）"
    fp["q_m_approximation_note"] = (
        f"冻结值 {q_approx:.17e} 是一阶近似 m·2^-k，不是精确批次命中概率；"
        f"以数值稳定式 numerically stable evaluation（-expm1(m·log1p(-2^-k))）求得 "
        f"{q_exact:.17e}，相对差 {rel:.3e}，远低于判定器容差 1e-9。"
        "为不触碰序号 2 的冻结统计块，序号 3 沿用该数值，但任何文档不得把它称为\"精确 q_m\"；"
        "稳定式结果也不得描述为无限精度的精确值，它只是该定义在 double 下的稳定求值")
    fp["q_m_exact_check"] = ("判定器使用数值稳定求值 -expm1(m·log1p(-2^-k))，对数学定义 "
                             "1-(1-2^-k)^m 进行独立重算；声明值与稳定求值结果的相对差异超过 1e-9 即拒收。"
                             "同时要求 run.q_m 存在、为有限数值，且与 prereg q_m 相对差 ≤1e-9"
                             "（A-005 / A-007b）。判定器不使用朴素式 1-(1-2^-k)**m，"
                             "因为它在 double 下无法区分一阶近似与精确概率")

    draft = {
        "schema": 3,
        "status": "DRAFT_FOR_REVIEW",
        "execution_approved": False,
        "S5_EXECUTION_APPROVED": "NOT ISSUED",
        "sequence_planned": 3,
        "draft_generated_utc": "2026-12-07T10:40:00Z",
        "last_modified_utc": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frozen_at_utc": None,   # 只有真正冻结时填写，不得用草案时间冒充
        "timestamp_rule": "草案生成时间与最近修时间分开记录；frozen_at_utc 由 SEAL 生成时写入",
        "supersedes": {"sequence": 2,
                       "prereg_sha256": sha(SRC),
                       "SEAL_sha256": sha(os.path.join(HERE, "results/s5_SEAL.json")),
                       "note": "序号 2 保留原样，不覆盖、不重建；本草案若冻结则成为序号 3。"},

        "frozen_params": fp,

        "field_definitions": {
            "hashes_nominal": {"含义": "计划执行的名义哈希数 B×M", "数据来源": "prereg 固定",
                               "value": nominal},
            "hashes_actual": {"含义": "实际执行的 SHA-256 次数", "数据来源": "GPU 运行计数",
                              "来源字段": "s5_budget_v2r2 输出 hashes_actual（每块一次 atomicAdd 累加）"},
            "hashes_saved": {"含义": "因首次命中提前退出而未执行的哈希数", "数据来源": "GPU 运行计数，并可独立复算",
                             "复算方式": "Σ_{i=1..hits_saved} (M − 1 − v_first,i)"},
            "hits_total": {"含义": "实际命中的 batch 总数", "数据来源": "GPU 运行结果",
                           "说明": "设备端 atomicAdd 在容量判断之前执行，与 cap 无关"},
            "hits_saved": {"含义": "成功保存的命中记录数", "数据来源": "GPU 运行结果"},
            "hits_dropped": {"含义": "因容量限制未保存的命中记录数", "数据来源": "GPU 运行结果"},
            "hash_budget": {"含义": "哈希预算上限（2^45）", "数据来源": "prereg 固定",
                            "value": fp["hash_budget"], "identity": "hash_budget = hashes_nominal + hash_remainder"},
            "batches": {"含义": "扫描批次数 B", "数据来源": "prereg 固定", "value": fp["batches"]},
            "hash_remainder": {"含义": "预算减去名义扫描量后的余数", "数据来源": "prereg 固定",
                               "value": fp["hash_remainder"],
                               "note": "余数只是预算未用满的部分，不构成额外扫描的 batch，也不得单独计为哈希"},
        },

        "measurement_rules": {
            "identity": "hashes_nominal = hashes_actual + hashes_saved",
            "identity_enforced_by": "s5_analyze_v2r2.py check_relations：三条独立断言（nominal==n*m、"
                                    "actual+saved==nominal、saved==Σ(M-1-v_first)）",
            "throughput_definition": ("hashes_actual / kernel_elapsed_s；禁止用 hashes_nominal 除以任何时间声称实际算力。"
                                     "kernel_elapsed_s 为 CUDA event 累加的纯 kernel 时间；"
                                     "scan_wall_elapsed_s 为主机单调时钟，覆盖扫描主循环（kernel 调用 + 逐波 D2H + 循环内主机操作），"
                                     "不含分配、初始化、排序、JSON 输出与清理，因此不是端到端时间；两者分开输出、不得互相替代"),
            "counter_overhead": {"measured_on": "k=40, n=2^30, 12,884,901,888 次哈希；v1 与 v2r2_1 各 5 次交替执行",
                                 "method": "v1→v2r2_1 成对交替，固定 GPU/参数/编译选项/运行环境；"
                                           "报原始时间与离散度；不扣除计数开销，不用于改变 S5 统计口径",
                                 "v1_kernel_s_raw": [2.0190, 2.0230, 2.0370, 2.0430, 2.0430],
                                 "v2r2_1_kernel_s_raw": [2.0514, 2.0605, 2.0659, 2.0787, 2.0767],
                                 "v1": {"mean": 2.0330, "median": 2.0370, "sd": 0.0113, "iqr": 0.0200},
                                 "v2r2_1": {"mean": 2.0666, "median": 2.0659, "sd": 0.0114, "iqr": 0.0162},
                                 "delta_mean_s": 0.0336,
                                 "overhead_fraction": 0.0165,
                                 "label": "5 次重复实测，计数开销约 +1.65%（均值差 0.0336 s，组内 sd ≈0.011 s）；"
                                          "仅作性能备注，非任何判据输入",
                                 "note": "R2.2 曾按单次测量报 +1.5%，本轮已用重复测量替换；"
                                         "不得扣除计数开销后再与 v1 名义吞吐比较"},
            "expected_savings": {"E_S_total": 176.0,
                                 "E_S_per_hit_batch": 5.5,
                                 "expected_hit_batches": 32.0,
                                 "saved_fraction": 5.0022e-12,
                                 "formula": "E[S_batch] = Σ_{j=1..M} (M-j) p (1-p)^{j-1}",
                                 "label": "数学期望，非任何一次运行的实测值；实测必须取自 hashes_saved",
                                 "superseded_value": 264,
                                 "superseded_reason": "把 Σ(M-j)=66 误除以 8（应除 M=12）"},
            "expected_hits_small_run": {
                "run": "k=40, m=12, n=2^30 batches",
                "q_m": q_approx,
                "lambda": 1073741824 * q_approx,
                "P_zero_hits": 2.718281828459045 ** (-(1073741824 * q_approx)),
                "note": "λ = B·q_m ≈ 0.01171875，零命中概率约 98.84%。此前说明中写的\"约 0.04\"有误，"
                        "已按精确 λ 更正。该规模只用于计时与计数路径冒烟，"
                        "不构成节省量（hashes_saved）路径的实测证据；节省量语义由 k=8 探针验证"},
            "acceptance_of_records": ("当 hits_dropped>0 时整次运行拒收（exit 3），"
                                      "不得用截断后的记录计算 hashes_saved"),
        },

        "schema_changes_from_sequence2": [
            {"item": "frozen_params.hashes_actual", "sequence2": nominal, "sequence3": "改名 hashes_nominal",
             "reason": "序号 2 该字段装的是 B×M，即名义值，与 v2 语义冲突"},
            {"item": "frozen_params.hashes_actual", "sequence3": "新建，占位 None，运行后填实测",
             "reason": "实际执行次数只能由 GPU 计数得出"},
            {"item": "frozen_params.hashes_saved", "sequence3": "新建，占位 None",
             "reason": "节省量只能由计数或独立复算得出"},
            {"item": "kernel", "sequence2": "s5_budget.cu " + "5b7ec9f6…",
             "sequence3": "s5_budget_v2r2_1.cu（在 v2r2 基础上再把设备端扫描循环改为防回绕形式："
                          "先判 i<nb 再累加，且 nb-i<=stride 时直接退出，覆盖 M=1 时 NBATCH 可达 ULLONG_MAX 的边界）"},
            {"item": "analyzer", "sequence2": "s5_analyze.py",
             "sequence3": "s5_analyze_v2r2_1.py（v2r2 基础上：run.q_m 设为必需字段并在 check_types 拦截缺失/非数值；"
                          "check_qm 先验 fp q_m 为有限正数、再做数值稳定式比较；collect_protected 对 manifest 改 fail-closed；"
                          "guard_paths 增 require_manifest，--skip-seal 时仅做路径保护）"},
            {"item": "frozen_params.q_m", "sequence3": "数值不变，新增定义/近似/校验三字段",
             "reason": "只补口径说明，不替换数值；避免既保留一阶近似又宣称\"精确 q_m\""},
            {"item": "manifest 完整性", "sequence3": "fail-closed",
             "reason": "清单缺失/为空/行不合 ^[0-9a-fA-F]{64}\\s+\\*?\\S 一律拒收（exit 3），不再静默忽略坏行"},
            {"item": "统计口径", "sequence3": "不变", "detail": "q_m 数值、δ、α、接受域、TOST、Poisson 交叉、Jensen 偏倚均原样复制"},
        ],

        # 判定器（s5_analyze_v2r2_1.py）从顶层读取 acceptance_region，与序号 2 prereg 布局一致；
        # 此处显式放一份，并在生成时断言与 unchanged_blocks_verbatim 中的副本逐字节相同。
        "acceptance_region": src["acceptance_region"],
        "acceptance_region_layout_note": ("顶层副本供判定器读取（与序号 2 布局一致）；"
                                          "unchanged_blocks_verbatim 中的同名块是审计副本，两者必须结构与值相同，并按 sort_keys/separators 确定性序列化后字节相同"),
        "unchanged_statistics_assertion": "见 unchanged_blocks_verbatim，逐块与序号 2 相等",
        "unchanged_blocks_verbatim": {k: src[k] for k in COPY_BLOCKS},

        "execution_platform": {
            "decision": "R2.3：S5 正式执行平台由 NVIDIA RTX 4080 SUPER（sm_89, CUDA 13.0）改为曙光 DCU（gfx936, HIP/DTK 26.04）",
            "hardware": {"vendor": "Hygon/Sugon", "device": "DCU", "isa": "gfx936", "compute_units": 80,
                         "host": "crdnotebook 容器；**配额以 cgroup 为准：cpu.max=1500000/100000（15 核）、memory.max=63,350,767,616 B（≈63.35 GB）**；"
                                 "宿主 128 vCPU / 528 GB 为机器规格，不是本容器可用量",
                         "note": "S3/S4 在 RTX 4080 SUPER 上采集，本平台变更只影响 S5；S3/S4 不重跑、不回溯"},
            "toolchain": {"compiler": "hipcc 6.3.26113（/opt/dtk/bin/hipcc, DTK 26.04）",
                          "build": "hipify-perl s5_budget_v2r2_1.cu > s5_budget_v2r2_1_hip.cpp && "
                                   "hipcc -O3 --offload-arch=gfx936 -o s5_budget_v2r2_1_dcu s5_budget_v2r2_1_hip.cpp",
                          "port_kind": "纯机械重命名：归一化 hip[A-Z]→cuda[A-Z] 后与 s5_budget_v2r2_1.cu 逐行 diff 为空（0 行差异）",
                          "no_nvcc": "本平台无 nvcc、无 /usr/local/cuda、无 nvidia-smi；sm_89 产物不再存在"},
            "device_sha256_check": {"msgA": "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd",
                                    "msgB": "a5e09433489eef6ef8ff2d54856e25f1561973db948f52da10bf19bbb14a1ecf",
                                    "verdict": "与 Python hashlib 逐位一致"},
            "cross_platform_equivalence": {"run": "k=8, m=12, nbytes=1, n_batches=65536, cap=4096",
                                           "cuda_sm89": "hits 2992 / nominal 786432 / actual 770142 / saved 16290",
                                           "dcu_gfx936": "同左",
                                           "index_and_variant_vectors": "2992 项逐元素相同，差异 0 条",
                                           "caveat": "等价性只在 k=8 探针与 cap/M=1 边界上验证；不是全量 2^45 的等价性证明"},
            "throughput_measured": {"config": "k=40, m=12, nbytes=5, n_batches=2^32（51,539,607,552 哈希）",
                                    "repeats": [{"kernel_s": 23.804844, "ghs": 2.165089},
                                                {"kernel_s": 23.855799, "ghs": 2.160465},
                                                {"kernel_s": 23.864617, "ghs": 2.159666}],
                                    "median_ghs": 2.160465,
                                    "note": "测量说明：3 次重复，仅作耗时预估依据，不参与任何统计判据"},
            "estimated_full_run": {"hash_budget": 35184372088832, "at_median_ghs": 2.160465,
                                   "seconds": 16285.6, "hours": 4.52,
                                   "with_5pct_margin_hours": 4.75,
                                   "supersedes": "原 v1 形态的 5,659.4 s / 94.3 min（6.217 GH/s，RTX 4080 SUPER）估算作废"},
            "statistics_unchanged": "frozen_params / field_definitions / measurement_rules / acceptance_region 四块"
                                    "在本轮改动前后规范化哈希相同（b5b935e585a84d73b2c10cc085a2618a9d30423c736aab6c717dd7ca0c59a5ec），"
                                    "平台变更不改任何统计参数与接受域；该证据只支持“统计设计未变”，"
                                    "不等于 CUDA/HIP 实现等价——实现层面的等价性由 cross_platform_equivalence 的有限范围交叉验证支持，"
                                    "且明确不是 2^45 全量的等价性证明",
            "timing_scope": {"structure": "hipEventRecord(t0) 紧贴 kernel 启动前、hipEventRecord(t1) 紧贴启动后、hipEventSynchronize(t1) 后取 hipEventElapsedTime 并累加；"
                                             "与 CUDA 版逐行相同（归一化 hip[A-Z]→cuda[A-Z] 后 diff 为空）",
                             "excluded": "hits 的 device→host 拷贝在 t1 之后，不计入 kernel_elapsed_s；scan_wall_elapsed_s 另以 CLOCK_MONOTONIC 记录整段",
                             "caveat": "事件实现语义由 DTK 决定，不能排除与 cudaEvent 的细微差异；因此只能称“DCU 平台实测吞吐量”，"
                                       "不得与 S4 的 6.229 GH/s 横向比较，也不得外推为 S4 性能"},
            "container_lifecycle": {"finding": "根文件系统为 overlay（upperdir 在 /data/lib/containerd/snapshots），/workspace 不是独立挂载卷；"
                                              "容器重建即丢失，nohup 不能防止平台回收",
                                    "action": "正式运行前确认平台回收策略与 /workspace 持久性；运行前后各存一次环境快照；结果文件在运行结束后立即回传本地并记录哈希"},
            "new_audit_items": ["计时口径：DCU 的 kernel_elapsed_s 来自 hipEvent，结构（起止位置/同步方式/范围）与 CUDA 版逐行一致，但事件实现语义由 DTK 决定，"
                                "因此只能称“DCU 平台实测吞吐量”，不得与 S4 的 6.229 GH/s 横向比较",
                                "6b 已在真实 DCU 二进制上执行（argc=10/6/wave=0/cap=0/k 非 8 倍数/target 非十六进制 全部按预期 exit 2）",
                                "若审核方要求 sm_89 交叉复核，需另备一台 NVIDIA 机器；本平台无法提供"],
        },
        "code_binding_r2_2_1": {
            "s5_budget_v2r2_1.cu": sha(os.path.join(HERE, "s5_budget_v2r2_1.cu")),
            "s5_analyze_v2r2_1.py": sha(os.path.join(HERE, "s5_analyze_v2r2_1.py")),
            "s5_analyze_v2r2_1_selftest.py": sha(os.path.join(HERE, "s5_analyze_v2r2_1_selftest.py")),
            "s5_prereg_v3_draft_v2r2_1.py": sha(os.path.join(HERE, "s5_prereg_v3_draft_v2r2_1.py")),
            "s5_equiv_lib.py（冻结，未改）": sha(os.path.join(HERE, "s5_equiv_lib.py")),
            "s5_budget_v2r2_1_hip.cpp（DCU 平台源，hipify 产物）": sha(os.path.join(HERE, "results", "dcu_gfx936", "s5_budget_v2r2_1_hip.cpp")),
            "binary_sha256_dcu_gfx936": "90876a53d1b61803e91b563087537b34569b00306ca63dc987087d23f28f2557",
            "binary_sha256_remote_sm89": "NOT_APPLICABLE_PLATFORM_CHANGED",
            "platform_change_reason": "R2.3 起 S5 正式执行平台改为曙光 DCU（gfx936），不再产出 sm_89 二进制；"
                                      "原 R2.2.1a 的 PENDING_RECOMPILE 槽位作废，不沿用任何 CUDA 二进制哈希",
            "note": "代码绑定只是草案内的自述，不构成冻结证据；真正的绑定在 manifest_v3 与 SEAL sequence 3",
        },

        "freeze_plan_sequence3": {
            "step_order": ["审核 v2 源码与草案（本文件）", "生成 manifest_v3", "生成 SEAL sequence 3",
                           "写入审计日志的完整 SEAL 哈希", "篡改测试与独立复核"],
            "hard_preconditions_before_freeze": [
                "统计四块与接受域已获审核方通过",
                "容器生命周期与结果持久化已验证（见 precondition_container_lifecycle，未满足则拒绝生成）",
                "冻结工具源码已审计且自检全 PASS",
            ],
            "manifest_should_include": ["s5_budget_v2r2_1.cu", "s5_analyze_v2r2_1.py", "s5_analyze_v2r2_1_selftest.py",
                                        "s5_prereg_v3_draft_v2r2_1.py", "s5_equiv_lib.py（不变，重新入清单）",
                                        "s5_prereg_v3.json",
                                        "results/S5 kernel v2r2_1 测试输出.txt",
                                        "results/S5 判定器 v2r2_1 自检输出.txt",
                                        "results/s5_probe_v2r2_1_k8.json", "results/s5_timing_v2r2_1_k40.json",
                                        "results/s5_binary_v2r2_1.sha256",
                                        "results/s5_container_lifecycle_evidence.json"],
            "manifest_must_not_include": ["manifest 自身", "SEAL 自身（防循环）"],
            "seal_anchor_plan": {
                "problem": "SEAL 的 sequence / frozen_at_utc 不被任何哈希覆盖，可被改而不被发现",
                "anchor": "把 s5_SEAL_v3.json 的完整 64 位十六进制 SHA-256 写入只追加审计日志",
                "must_also_record": ["sequence=3", "冻结时间", "序号 2 SEAL 的完整 SHA-256 作为 superseded"],
                "forbidden": "只记 366467fe… 这类截断前缀作为唯一证据",
                "optional_extra": "独立时间戳服务或外部版本库提交记录",
            },
            "precondition_container_lifecycle": {
                "classification": "硬性前置条件（不是一般性风险提示）：任一项未验证即禁止启动正式 S5 运行，"
                                  "也禁止生成 manifest_v3 与 SEAL sequence 3",
                "risk_statement": "2^45 满量程在 DCU 上约 4.52 h（含 5% 余量为 4.75 h）；若容器在此期间被平台回收，"
                                  "且输出只存在于 /workspace 或 overlay 上层，整次运行结果丢失且无法恢复；"
                                  "当前事实是根文件系统为 overlay、/workspace 不是独立挂载卷、容器重建即丢失，"
                                  "nohup 只能降低 SSH 断线风险，不能防止容器回收",
                "requirements": {
                    "R1_runtime_env": "正式运行前确认平台的容器回收策略、空闲休眠策略与最长运行时间限制，"
                                      "并留下可引用的依据（控制台截图编号、工单号或平台文档原文），写入证据文件",
                    "R2_persistence": "正式输出不得只保存在 /workspace 或容器 overlay；必须确认存在可跨容器重建保留的位置"
                                      "（独立挂载卷、对象存储或外部主机），并至少完成一次真实写入与读回校验",
                    "R3_result_protection": "运行前保存环境快照（工具链版本、设备信息、cgroup 配额、源码与二进制 SHA-256）；"
                                            "运行结束后立即把日志、结果文件与环境信息复制到持久化位置，并逐文件复核 SHA-256",
                    "R4_interruption_recovery": "若平台不能保证容器连续存活，必须先设计可验证的检查点与恢复机制"
                                                "（按批 checkpoint、已扫描批数与命中记录落盘到持久化位置、恢复后一致性校验），"
                                                "并且不得把 nohup 当作容器存活保障",
                },
                "evidence_file": "results/s5_container_lifecycle_evidence.json",
                "evidence_required_fields": {
                    "reclaim_policy": "字符串，平台容器回收策略原文摘要，非空",
                    "idle_suspend_policy": "字符串，空闲休眠策略原文摘要，非空",
                    "max_runtime_policy": "字符串，最长运行时间限制原文摘要，非空",
                    "lifecycle_policy_verified": "布尔，必须恰为 true",
                    "persistent_storage_path": "字符串，绝对路径且不得以 /workspace 开头，非空",
                    "persistent_storage_verified": "布尔，必须恰为 true（须含一次真实写读校验记录）",
                    "checkpoint_restore_verified": "布尔，必须恰为 true；若平台不能保证连续存活，此字段对应检查点/恢复机制已验证",
                    "evidence_source": "字符串，依据来源（截图编号 / 工单号 / 平台文档 URL），非空",
                    "verified_by": "字符串，验证人，非空",
                    "verified_at_utc": "ISO-8601 UTC 时间戳，且距 freeze 时刻不超过 24 h（避免陈旧证据）",
                },
                "refusal_code": "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED",
                "enforced_by": "s5_freeze_v3.py check_container_lifecycle()：freeze 模式下，证据文件缺失、JSON 不可解析、"
                               "字段缺失或类型不符、任一布尔未置 true、persistent_storage_path 落在 /workspace 或非绝对路径、"
                               "verified_at_utc 缺失或超过 24 h，均以 exit 3 拒绝，且在写入任何文件之前返回",
                "binding": "证据文件本身进入 manifest，其 SHA-256 与 verified_at_utc 同时写入 SEAL 的 lifecycle_gate 块"
                           "与外部锚定记录，使“运行环境已核实”这一事实可追溯",
                "current_state": "证据文件尚不存在；容器回收策略与持久化位置均未取得平台侧确认，"
                                 "因此本前置条件当前为 NOT_VERIFIED，manifest_v3 与 SEAL3 不生成",
            },
        },

        "kernel_param_limits": {"k_cli_initial": [1, 256],
                               "k_effective": "由 nbytes*8==k 约束后实际为 {8,16,24,32,40,48,56,64}；"
                                              "CLI 解析层接受 [1,256]，但任何非 8 倍数的 k 会在 nbytes*8!=k 处 exit 2",
                               "nbytes": [1, 8], "m": [1, 256], "wave": ">=1",
                               "n_batches": "<= floor(ULLONG_MAX/m)，超出即 exit=2（K-004）",
                               "grid_rounding": "W/block + (W%block?1:0)，不经 W+block-1，避免 2^64 附近回绕（K-004）",
                               "argc": "严格为 7/8/9；argc<7 或 argc>9 一律 exit 2，多余参数不得被静默忽略"
                                       "（R2.2.1a，审核意见）；--selftest 单独入口在这一检查之前处理",
                               "loop_termination": "设备端 for(;;){ if(i>=nb) break; ...; if(nb-i<=stride) break; i+=stride; }，"
                                                   "先判后加，M=1 且 NBATCH 接近 ULLONG_MAX 时亦不回绕（K-004b）",
                               "reason": "nbytes≤8 使 k≤64 与 tgt[8]/设备端 8 字节缓冲一致（K-001）；"
                                         "名义哈希数必须先证明可表示，再参与统计"},

        "revision_log": {
            "R2.2 → R2.2.1": [
                "K-004b：设备端扫描循环改防回绕，覆盖 M=1 且 NBATCH→ULLONG_MAX 的通用参数范围；"
                "M=1 单 wave 与 16 wave 两例 n=2^24 均正常终止且 nominal==actual（未重复扫描）",
                "A-007b：run.q_m 改为必需，缺失或非数值在 check_types 即拒收；自检 M 段两例验证",
                "A-006b：manifest 解析 fail-closed（缺失/为空/坏行 → exit 3）；自检 N 段四例验证",
                "更正 k=40 n=2^30 的预期命中数：λ=0.01171875、P(X=0)≈98.84%（原写 0.04 有误）",
                "q_m 三字段补齐：q_m_definition / q_m_approximation_note / q_m_exact_check，数值不变",
                "性能开销改用 v1 与 v2r2_1 各 5 次交替实测：均值 2.0330 vs 2.0666 s，约 +1.65%",
                "端到端联调新发现①：冻结库 s5_equiv_lib.q_m 的朴素式在 double 下与一阶近似逐位相同，"
                "分辨不出 5.0e-12 近似差；库未改，判定器改用 q_m_stable（expm1/log1p）并把两式差异写入 q_m_model",
                "端到端联调新发现②：草案原先缺顶层 acceptance_region（只在 unchanged_blocks_verbatim 内），"
                "与判定器按序号 2 布局读取不一致；已在顶层补一份并断言两份相同",
                "端到端联调新发现③：binom_pass_range 返回 None 时原代码在 reg_b[0] 处抛 TypeError；"
                "改为 REFUSED_REGION_UNDEFINED（exit 3）",
                "R2.3（平台变更）：S5 正式执行平台改为曙光 DCU gfx936（DTK 26.04 / hipcc 6.3.26113），"
                "新增顶层 execution_platform 块；binary_sha256 改用 DCU 产物，sm_89 槽位标 NOT_APPLICABLE_PLATFORM_CHANGED；"
                "统计四块未改（规范化哈希 b5b935e5… 前后一致）；满量程耗时估算由 94.3 min 改为 4.52 h（中位 2.160465 GH/s）",
                "R2.2.1a：kernel main 增加 argc 上限（argc<7 || argc>9 → exit 2），堵住多余参数被静默忽略；"
                "kernel_param_limits 拆成 k_cli_initial=[1,256] 与 k_effective={8,16,...,64} 两层；"
                "测试脚本增 6b 段（argc=10 拒绝、argc=9 正常解析、wave=0 与 argc=6 拒绝）——"
                "该段尚未在 GPU 上执行（实例端口不可达），binary_sha256 记为 PENDING_RECOMPILE",
                "R2.3a（审核方裁定落实）：容器生命周期与结果持久化由“风险提示”升级为 freeze_plan_sequence3 内的"
                "硬性前置条件 precondition_container_lifecycle（R1 运行环境 / R2 持久化 / R3 结果保护 / R4 中断恢复），"
                "并新增拒绝码 REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED 及证据文件 results/s5_container_lifecycle_evidence.json；"
                "证据文件进入 manifest，其 SHA-256 与 verified_at_utc 写入 SEAL.lifecycle_gate 与外部锚定记录；"
                "统计四块仍未改动",
                "审核方复核提示落实：q_m<=0 在 check_qm 入口前置拒绝（否则 run 侧相对差除以 0 会抛 "
                "ZeroDivisionError），q_m 的稳定式不可计算（非有限/<=0）同样前置拒绝；自检 M 段增 0/负值/正式模式三例",
            ],
            "未做": ["未重新生成序号 2 任何冻结件", "未生成 manifest_v3", "未生成 SEAL sequence 3",
                   "未签发 S5_EXECUTION_APPROVED"],
        },

        "validity_and_exit_semantics": {
            "exit_0": "判定器与 kernel 返回 0 表示链上各项检查通过；但 --skip-seal 下的 exit 0 不代表正式实验结果有效，"
                      "该模式跳过封印校验，仅供联调与自检，输出会标记 NOT_A_RESULT_SEAL_SKIPPED，不得作为 S5 结果引用",
            "exit_2": "Kernel CLI 参数错误（含 argc<7、argc>9、parse_u64_strict/parse_hex_strict 失败、nbytes*8!=k、"
                      "NBATCH*M 溢出）",
            "exit_3": "判定器输入、路径、统计接受域或一致性检查失败（含 REFUSED_REGION_UNDEFINED）",
            "exit_4": "正式模式下封印校验失败（manifest/SEAL/prereg 绑定不一致）",
            "priority": "先路径保护（exit 3），再封印校验（exit 4）；路径错误不需要先证明 prereg 未被篡改",
        },
        "still_not_approved": [
            "本草案（R2.2.1）未经审核，不得作为冻结件引用",
            "执行许可仍为 NOT ISSUED",
            "2^45 正式运行未进行，hashes_actual 无值",
        ],
    }

    json.dump(draft, open(OUT, "w"), indent=2, ensure_ascii=False)
    print("written:", os.path.relpath(OUT, HERE))
    print("sha256 :", sha(OUT))
    print("hashes_nominal =", nominal)
    # 顶层副本与审计副本：结构/值相等 + 确定性序列化后的字节相等（审核方第 3 条）
    canon = dict(sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert draft["acceptance_region"] == draft["unchanged_blocks_verbatim"]["acceptance_region"]
    assert (json.dumps(draft["acceptance_region"], **canon).encode("utf-8")
            == json.dumps(draft["unchanged_blocks_verbatim"]["acceptance_region"], **canon).encode("utf-8"))
    print("统计块逐块与序号 2 相等:", all(draft["unchanged_blocks_verbatim"][k] == src[k] for k in COPY_BLOCKS))
    print("接受域:", draft["unchanged_blocks_verbatim"]["acceptance_region"])


if __name__ == "__main__":
    main()