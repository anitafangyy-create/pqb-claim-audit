#!/usr/bin/env python3
"""由 R2.2.3 device-pack 草案派生 R2.2.4（仅供审查，不是冻结件）。

只做三件事：
  1. 把 binding 从"待重建"改成"已在目标设备编译"的真实值（源码/二进制/采集器哈希按磁盘实测填写）；
  2. 把 device_policy 的获准采集器换成本轮实际使用的 1.3；
  3. 把 uuid_exact 的语义改成真实设备的两种编码形式，并把本轮实测观测**作为观测**登记
     （不当成接口契约的证明）。
统计块、接受域、TOST 口径、预算关系、salt/target、e001_reference 一律不动。
"""
import hashlib
import json
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(BASE))     # .../pqb-security-research
DELIV = os.path.join(ROOT, "deliverables")
SRC = os.path.join(DELIV, "s5_prereg_v3_device_pack_draft.json")
OUT = os.path.join(DELIV, "s5_prereg_v3_device_pack_draft_v2r4.json")

BINARY = "bc378a5fd6e58f0acb11b3c582fd3f3d1a72a581726288e9b48af541008dad6a"
COLLECTOR = "25b870437967c95e55c2b9e81faf7d56f6759c0ee638a85b2774ae8445ac5e59"
LAUNCHER = "8ed2214c56c12bfce45e6bbbe961f46570139231c7ca305949efddc0239e012f"
SCANNER_SRC = "e7735912f4aca29dd7ac3a8e05b61e918229795ac7c40e33be4bc824da492914"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    doc = json.load(open(SRC, encoding="utf-8"))

    doc["last_modified_utc"] = "2026-12-14T07:10:00Z"
    doc["supersedes"]["device_pack_draft"] = {
        "file": "s5_prereg_v3_device_pack_draft.json",
        "sha256": sha256_file(SRC),
        "note": "本版取代该草案的设备证据部分；统计块与其一致，不追溯修改序号 2",
    }

    # 1) binding：真实编译产物
    doc["binding"] = {
        "status": "BINARY_BUILT_PENDING_SIGNATURE",
        "binary_sha256_dcu_gfx936": BINARY,
        "binary_bytes": 167112,
        "binary_path_on_device": "/workspace/pqb/c3_scaling/s5_budget_v3_dcu",
        "binary_status": "COMPILED_ON_TARGET_20261214",
        "build": {
            "command": "/opt/dtk/bin/hipcc --offload-arch=gfx936 -O3 -o s5_budget_v3_dcu s5_budget_v3.cu",
            "toolchain_dir": "/opt/dtk/bin",
            "warnings": {"count": 10, "kind": "-Wreturn-type",
                         "disposition": "已知模式，未补 return，未屏蔽告警"},
        },
        "source_sha256": {
            "s5_budget_v3.cu": SCANNER_SRC,
            "s5_launcher.py": LAUNCHER,
            "s5_device_attrs.py": COLLECTOR,
        },
        "note": ("二进制哈希由设备上 sha256sum 实测，与本机下载产物比对一致；"
                 "本块只登记身份，不表示已获准执行；frozen=false"),
        "frozen": False,
    }

    # 2) device_policy：获准采集器换为 1.3
    pol = doc["device_policy"]
    pol["approved_collector_sha256"] = [COLLECTOR]
    pol["collector_version"] = "s5-device-attrs/1.3"
    pol["max_attr_age_seconds"] = 3600
    pol["rule"] = ("formal 只接受 mode=on_device 的现场产物；--expect-collector-sha256 必须落在获准集合内；"
                   "--max-attr-age 只能缩短不能延长；有效值取 min(策略值, 命令行值)")

    # 3) runtime_correspondence：按真实编码形式改写语义 + 登记观测
    rc = doc["device_evidence_contract"]["runtime_correspondence"]
    rc["level_semantics"]["uuid_exact"] = (
        "扫描进程在首个 kernel 前自报的 UUID 与采集产物所选设备 UUID，"
        "按 normalization_rules 换算到同一 token 域后逐字符相等；两侧 token 长度必须相同"
        "（16 位或 32 位小写 hex，无前缀无分隔符）")
    rc["normalization_rules"] = {
        "hsa": "rocminfo 的 Uuid 必须为 'GPU-' + 16 位 hex（→16 位 token）或 'GPU-' + 8-4-4-4-12（→32 位 token）；"
               "空值、全零、截断、超长、非 hex、分组位置不符一律拒绝，不做前缀匹配",
        "hip": "扫描器输出的 32 位 hex：若逐字节解出 16 个 ASCII 小写 hex 字符则取该 16 字符为 token，"
               "否则按二进制 UUID 保留 32 位 hex；大写、全零、长度不符一律拒绝",
        "why_two_forms": "实测本设备 HIP 侧 16 字节内装的是 ASCII 文本，HSA 侧是 16 位 hex 文本，"
                         "两者只有经上述规则才落在同一域",
    }
    doc["device_format_observations"] = {
        "observed_utc": "2026-12-14T02:18:37Z",
        "host": "<container-id>",
        "items": [
            {"id": "F-1", "assumption": "gcnArchName == rocminfo Name（均为裸 gfx936）",
             "observed": "HIP 报 gfx936:sramecc+:xnack-", "consequence": "严格相等比较会误拒",
             "handling": "只比 ':' 前的基础名，后缀原样记录"},
            {"id": "F-2", "assumption": "rocminfo Uuid 形如 GPU-8-4-4-4-12（40 字符）",
             "observed": "GPU-0014ba8a64de2921（16 位 hex，无分组）",
             "consequence": "长度 40 的校验会拒绝真实设备", "handling": "接受 16 位与 8-4-4-4-12 两种形式"},
            {"id": "F-3", "assumption": "hipUUID 是 16 字节二进制 UUID",
             "observed": "16 字节装 ASCII 文本，打印为 30303134626138613634646532393231",
             "consequence": "两侧 token 不同域，无法比较", "handling": "按 ASCII 解码规则归一"},
            {"id": "F-4", "assumption": "加速器 agent 的 Device Type 为 GPU",
             "observed": "Device Type: HCU", "consequence": "解析为空 → REFUSED_NO_GPU_AGENT",
             "handling": "接受 GPU 与 HCU，原文 device_type 保留不改写"},
            {"id": "F-5", "assumption": "--tool-path 指向待取证的可执行",
             "observed": "该参数是替代 rocminfo 的可执行，被无参运行",
             "consequence": "传扫描器二进制得到 rc=2 → REFUSED_TOOL_FAILED",
             "handling": "用法固定为 --tool-path /opt/dtk/bin/rocminfo"},
        ],
        "evidence": {
            "note": "五条都在真机上被否证，且都补了拒绝用例；证据文件见 deliverables/evidence/v43_真实设备格式适配_20261214.md",
        },
    }
    doc["device_evidence_contract"]["observed_device"] = {
        "scope": "单设备、单会话、可见性三变量均未设置",
        "arch_hip_full": "gfx936:sramecc+:xnack-",
        "arch_base": "gfx936",
        "rocminfo_device_type": "HCU",
        "uuid_rocminfo": "GPU-0014ba8a64de2921",
        "uuid_token": "0014ba8a64de2921",
        "uuid_hip_printed": "30303134626138613634646532393231",
        "preflight_result": "PREFLIGHT_OK，correspondence_level=uuid_exact",
        "preflight_utc": "2026-12-14T02:18:37Z",
        "caveat": ("这是单次观测，只证明本会话内两侧 token 相等；不证明 rocminfo 枚举顺序一般性等于 "
                   "HIP 可见设备顺序，也不证明扫描进程实际使用了该设备（本次全量运行为 synthetic_unbound）"),
    }

    # 4) still_not_approved：按事实更新
    doc["still_not_approved"] = [
        "本草案（R2.2.4）未经审核，不得作为冻结件引用",
        "执行许可仍为 NOT ISSUED",
        ("已完成一次 2^45 全量运行（X=29、EQUIVALENCE_DECLARED），但该运行 binding_mode=synthetic_unbound、"
         "binary_bound=0，不构成正式证据，不得当作预注册实验结论"),
        "正式（绑定）运行未进行：尚缺 manifest、SEAL sequence 3 与执行签发",
        "device_policy 与 device_evidence_contract 未经审核方通过",
        ("运行时设备标识对应已在本 pod 走通一次（uuid_exact），但只覆盖单卡、无可见性变量的单次会话；"
         "多卡与设置了可见性变量的情形未验证"),
        "E-001 尚未生效（PROPOSED_NOT_EFFECTIVE），不得据此宣称恢复已验证",
        "本草案为设备验证准备包，位于 deliverables/，不是 results/ 下的正式草案；正式化须走新一轮版本序列",
    ]

    doc["code_binding_r2_2_1"]["s5_budget_v3.cu（设备扫描器源码）"] = SCANNER_SRC
    doc["code_binding_r2_2_1"]["s5_launcher.py（1.7）"] = LAUNCHER
    doc["code_binding_r2_2_1"]["s5_device_attrs.py（1.3）"] = COLLECTOR
    doc["code_binding_r2_2_1"]["binary_sha256_dcu_gfx936"] = BINARY

    doc["device_pack_meta"].update({
        "pack_generated_utc": "2026-12-14T07:10:00Z",
        "pack_revision": "R2.2.4-device-pack-draft-v3",
        "collector_sha256": COLLECTOR,
        "launcher_sha256": LAUNCHER,
        "scanner_source_sha256": SCANNER_SRC,
        "launcher_version": "s5-launcher/1.7",
        "collector_version": "s5-device-attrs/1.3",
    })

    doc["revision_log"].append({
        "from": "R2.2.3 device-pack 草案 v2",
        "to": "R2.2.4 device-pack 草案 v3",
        "changes": [
            "binding 由 PENDING_BINARY_REBUILD 改为 BINARY_BUILT_PENDING_SIGNATURE，填入设备实测二进制哈希与体积",
            "binding.source_sha256 更新为磁盘当前值（扫描器 e7735912、启动器 1.7、采集器 1.3）",
            "device_policy.approved_collector_sha256 换为 1.3（25b87043），有效期不变",
            "runtime_correspondence.uuid_exact 语义改为按 token 域比较，并补 normalization_rules（含两种编码的拒绝面）",
            "新增 device_format_observations：五条被真机推翻的假设及处理方式",
            "新增 device_evidence_contract.observed_device：本 pod 单次观测值与 caveat",
        ],
        "unchanged": ["统计块、接受域、TOST 口径、预算关系、salt/target、e001_reference"],
        "note": "仍为 DRAFT_FOR_REVIEW；本版只把设备侧事实写实，不构成任何批准",
    })

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("wrote", OUT, os.path.getsize(OUT), "bytes")
    print("sha256", sha256_file(OUT))
    print("status", doc["status"], "| approved:", doc["execution_approved"],
          "|", doc["S5_EXECUTION_APPROVED"], "| binding:", doc["binding"]["status"])
    return 0


if __name__ == "__main__":
    sys.exit(main())