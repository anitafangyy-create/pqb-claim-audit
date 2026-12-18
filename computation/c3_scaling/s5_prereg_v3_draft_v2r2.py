#!/usr/bin/env python3
"""s5_prereg_v3_draft_v2r2.py — 生成 S5 序号 3 的 prereg 草案（R2.2 版，不是冻结件）

原则：
  1. 统计口径一律从已冻结的序号 2 prereg 原样复制，并逐块断言相等；草案只改字段命名与计量规则。
  2. hashes_actual / hashes_saved 在 prereg 里是"定义 + 测量规则"，不填运行结果。
  3. 176 只作为期望节省量出现，明确标注"非实测值"。
  4. 不写任何冻结材料；输出 status=DRAFT_FOR_REVIEW，execution_approved=false。

输出：results/s5_prereg_v3_draft.json
"""
import datetime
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
    """远程编译产物的 SHA-256；未编译时明确写 PENDING_COMPILE，不猜。"""
    p = os.path.join(HERE, "results/s5_binary_v2r2.sha256")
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
            "counter_overhead": {"measured_on": "k=40, n=2^30, 12,884,901,888 次哈希",
                                 "v1_kernel_s": 2.036, "v2r1_kernel_s": 2.067,
                                 "repeats_per_version": 1,
                                 "overhead_fraction": 0.015,
                                 "label": "初步测量（每版本 n=1，无重复与离散度），不足以作为严格性能开销估计",
                                 "note": "计数开销约 +1.5%，属测量本身；不得扣除后再与 v1 名义吞吐比较"},
            "expected_savings": {"E_S_total": 176.0,
                                 "E_S_per_hit_batch": 5.5,
                                 "expected_hit_batches": 32.0,
                                 "saved_fraction": 5.0022e-12,
                                 "formula": "E[S_batch] = Σ_{j=1..M} (M-j) p (1-p)^{j-1}",
                                 "label": "数学期望，非任何一次运行的实测值；实测必须取自 hashes_saved",
                                 "superseded_value": 264,
                                 "superseded_reason": "把 Σ(M-j)=66 误除以 8（应除 M=12）"},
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
             "sequence3": "s5_budget_v2r2.cu（实际哈希计数、首次命中 variant、显式截断计数、"
                          "nbytes≤8、时间字段拆分与更名、host 分配检查、NBATCH*M 与 grid 溢出防护）"},
            {"item": "analyzer", "sequence2": "s5_analyze.py",
             "sequence3": "s5_analyze_v2r2.py（换输入契约 + 类型/范围/起点/路径/q_m 一致性校验，"
                          "q_m 必需、run.q_m 对照、源码/库/审计日志路径保护、超大整数防护）"},
            {"item": "统计口径", "sequence3": "不变", "detail": "q_m、δ、α、接受域、TOST、Poisson 交叉、Jensen 偏倚均原样复制"},
        ],

        "unchanged_statistics_assertion": "见 unchanged_blocks_verbatim，逐块与序号 2 相等",
        "unchanged_blocks_verbatim": {k: src[k] for k in COPY_BLOCKS},

        "code_binding_r2_2": {
            "s5_budget_v2r2.cu": sha(os.path.join(HERE, "s5_budget_v2r2.cu")),
            "s5_analyze_v2r2.py": sha(os.path.join(HERE, "s5_analyze_v2r2.py")),
            "s5_analyze_v2r2_selftest.py": sha(os.path.join(HERE, "s5_analyze_v2r2_selftest.py")),
            "s5_prereg_v3_draft_v2r2.py": sha(os.path.join(HERE, "s5_prereg_v3_draft_v2r2.py")),
            "s5_equiv_lib.py（冻结，未改）": sha(os.path.join(HERE, "s5_equiv_lib.py")),
            "binary_sha256_remote_sm89": _binary_sha(),
            "note": "代码绑定只是草案内的自述，不构成冻结证据；真正的绑定在 manifest_v3 与 SEAL sequence 3",
        },

        "freeze_plan_sequence3": {
            "step_order": ["审核 v2 源码与草案（本文件）", "生成 manifest_v3", "生成 SEAL sequence 3",
                           "写入审计日志的完整 SEAL 哈希", "篡改测试与独立复核"],
            "manifest_should_include": ["s5_budget_v2r2.cu", "s5_analyze_v2r2.py", "s5_analyze_v2r2_selftest.py",
                                        "s5_equiv_lib.py（不变，重新入清单）", "s5_prereg_v3.json",
                                        "results/S5 R2.2 测试与自检输出.txt",
                                        "results/S5 kernel 修订版 v2 差异审计表.md"],
            "manifest_must_not_include": ["manifest 自身", "SEAL 自身（防循环）"],
            "seal_anchor_plan": {
                "problem": "SEAL 的 sequence / frozen_at_utc 不被任何哈希覆盖，可被改而不被发现",
                "anchor": "把 s5_SEAL_v3.json 的完整 64 位十六进制 SHA-256 写入只追加审计日志",
                "must_also_record": ["sequence=3", "冻结时间", "序号 2 SEAL 的完整 SHA-256 作为 superseded"],
                "forbidden": "只记 366467fe… 这类截断前缀作为唯一证据",
                "optional_extra": "独立时间戳服务或外部版本库提交记录",
            },
        },

        "kernel_param_limits": {"nbytes": [1, 8], "m": [1, 256], "wave": ">=1",
                               "n_batches": "<= floor(ULLONG_MAX/m)，超出即 exit=2（K-004）",
                               "grid_rounding": "W/block + (W%block?1:0)，不经 W+block-1，避免 2^64 附近回绕（K-004）",
                               "reason": "nbytes≤8 使 k≤64 与 tgt[8]/设备端 8 字节缓冲一致（K-001）；"
                                         "名义哈希数必须先证明可表示，再参与统计"},

        "still_not_approved": [
            "本草案（R2.2）未经审核，不得作为冻结件引用",
            "执行许可仍为 NOT ISSUED",
            "2^45 正式运行未进行，hashes_actual 无值",
        ],
    }

    json.dump(draft, open(OUT, "w"), indent=2, ensure_ascii=False)
    print("written:", os.path.relpath(OUT, HERE))
    print("sha256 :", sha(OUT))
    print("hashes_nominal =", nominal)
    print("统计块逐块与序号 2 相等:", all(draft["unchanged_blocks_verbatim"][k] == src[k] for k in COPY_BLOCKS))
    print("接受域:", draft["unchanged_blocks_verbatim"]["acceptance_region"])


if __name__ == "__main__":
    main()