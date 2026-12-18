#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3_1.py — S5 序号 3（DCU）冻结工具，R2.3b 修订版

本文件替代 s5_freeze_v3.py（95e36974…）。替代原因：审核方对 v3 作出「未通过源码审计」判定，
指出序号 2 冻结链验证不足、路径未限制在 root 内、锚定记录可触发未处理异常等问题。
v3 原文件保留不动，作为审计历史；本文件是新的审核对象。

修订对应关系（审核方 P0/P1/P2）：

P0-1 序号 2 冻结链：以固定基准校验，而不是以 manifest 自身列出的内容为完整性依据。
     - manifest 文件 SHA-256 必须等于 SEQ2_MANIFEST_SHA256；
     - 条目必须恰好 26 条，路径集合与哈希必须逐条等于 SEQ2_EXPECTED，禁止重复、缺失、多余；
     - 每条哈希必须是 64 位小写十六进制，路径必须通过 root 边界检查；
     - s5_SEAL.json 的 SHA-256 必须等于 SEQ2_SEAL_SHA256，且其 JSON 内 sequence=2、
       frozen_at_utc 与 SEQ2_SEAL_META 一致。只读到 SEAL 文件不算通过。
P0-2 路径安全：所有外部传入或从文件读到的路径统一经 safe_join()：拒绝绝对路径、盘符、
     ~、NUL、.. 逃逸；再用 realpath 确认仍在 root 真实路径之内（符号链接不可逃逸）。
     输出路径额外拒绝「目标本身是符号链接」与「父目录是符号链接指向外部」。
P0-3 实际输入隔离：先构造实际 inputs（含 --prereg 替换结果），再对完整集合做隔离检查，
     比较的是 realpath 集合，因此 ./、绝对路径、符号链接别名都不能绕过。
P0-4 代码绑定：使用显式白名单。未知键拒绝；必需键缺失拒绝；绑定文件缺失拒绝；
     哈希必须是 64 位小写十六进制；哨兵值只允许出现在声明的哨兵键上并以正则校验；
     说明性字段只允许出现在声明的 prose 键上。不再用「长度不等于 64 就跳过」的规则。
P0-5 生命周期门槛：persistent_storage_path 与证据文件本身都做 realpath 检查，
     解析后落在 /workspace（容器 overlay）即拒绝；证据文件若是指向 root 之外的符号链接亦拒绝。

P1-1 锚定记录：逐行 json 解析后先 isinstance(rec, dict)；字段逐个校验类型；
     文件末尾必须是换行，否则拒绝（不自动修补）；记录不存在/无法解析均转为 Refused。
P1-2 并发与原子性：整个 freeze 持有独占 flock；产物用同目录临时文件 + fsync + os.replace；
     锚定追加用 O_APPEND 并 fsync。写入顺序为 manifest → SEAL → 锚定，
     任一步中断都会留下可识别的状态，由 --mode status 报告、--mode resolve-partial 受控收尾。
P1-3 异常统一：main() 捕获 Refused 与 OSError/JSONDecodeError/UnicodeDecodeError/
     KeyError/TypeError/ValueError，全部转为退出码 3 并打印拒绝码；兜底 Exception 转
     REFUSED_UNEXPECTED，不向外抛 traceback。

P2 时间与责任字段：verified_at_utc 必须是 ISO-8601 UTC 且不超过 24 h、不在未来；
     证据必须写明 verified_by 与 evidence_source。

三种模式（外加两个运维模式）：
  check           只读预演，打印将写入内容，不落盘
  rehearsal       演练，只写 results/_rehearsal_seq3/，SEAL 内 rehearsal=true
  freeze          正式生成，需 prereg FROZEN + approved + 生命周期证据通过
  status          只读，报告当前冻结状态（CLEAN/AFTER_MANIFEST/AFTER_SEAL/ANCHORED）
  resolve-partial 受控处理未完成事务，必须显式给出与实测一致的 --expect-state
"""

import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

SEQUENCE_REQUIRED = 3
SEQ_PREV = 2

MANIFEST_NAME = "results/s5_freeze_manifest_v3.sha256"
SEAL_NAME = "results/s5_SEAL_v3.json"
ANCHOR_NAME = "results/S5 SEAL 锚定记录.jsonl"
REHEARSAL_DIR = "results/_rehearsal_seq3"
LOCK_NAME = "results/.s5_freeze_v3_1.lock"
RESOLUTION_LOG = "results/S5 未完成事务处理日志.jsonl"

LIFECYCLE_EVIDENCE_NAME = "results/s5_container_lifecycle_evidence.json"
LIFECYCLE_MAX_AGE_HOURS = 24
LIFECYCLE_STR_FIELDS = ("reclaim_policy", "idle_suspend_policy", "max_runtime_policy",
                        "persistent_storage_path", "evidence_source", "verified_by")
LIFECYCLE_BOOL_FIELDS = ("lifecycle_policy_verified", "persistent_storage_verified",
                         "checkpoint_restore_verified")

# ---------------------------------------------------------------- 序号 2 固定基准
SEQ2_MANIFEST_REL = "results/s5_freeze_manifest.sha256"
SEQ2_SEAL_REL = "results/s5_SEAL.json"
SEQ2_MANIFEST_SHA256 = "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76"
SEQ2_SEAL_SHA256 = "366467fec97b0ff2eccd5dda8e0cce4b9b7f3aae46c859021c656549b58650b8"
SEQ2_SEAL_META = {"sequence": 2, "frozen_at_utc": "2026-12-07T06:04:49+00:00",
                  "schema": "PQB-C3-S5-SEAL/1.0",
                  "manifest_sha256": "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76",
                  "manifest_entries": 26}
SEQ2_ENTRY_COUNT = 26
SEQ2_EXPECTED = {
    "s5_budget.cu": "5b7ec9f69ea4231c6c20056335800e6921d2fad80adb4b236f9544144445f6e6",
    "s4_cpu_verify.c": "4a274ce08a615abc69de93151b94a1e3ab5b00db5d8035cce9df0899e3198990",
    "s5_equiv_lib.py": "5c3d2b2576241655dfe3f3ce46c0717ce594858392e90ae16ba5a3c3a244d25d",
    "s5_power_equiv.py": "14b310325202e56c81033466f38d48705eb9f740e1ddb14dfa2f1a73effb898e",
    "s5_analyze.py": "2269a1e737701b694f2ce89504784c3c6572af7786735c0d55935b84fea89f87",
    "s5_analyze_selftest.py": "7425ec3ffa524c15d976bf4933efb8b7e0d164e53d2c6f369d9279109a024047",
    "s5_seal_check.py": "504c4343542a993e498deaccb47d8a26d0c773024d6b3f96231e30de4a235cad",
    "s5_verify_windows.py": "252a000405d6435ae1b1534d6afb6d767f611168f03e1a53efc9665e28031c3a",
    "s5_smoke.sh": "f1c72655977fe7203dc59e6a7a8e7143af6c0bc72a886b787b7543f17ac1eeb6",
    "s5_prereg_final.py": "7f8d6ec7d6ad0af01b0431a33933ae46dc6fa02f2af3be45d644e23ce0617ca9",
    "s5_freeze.py": "8d050281f2fbc451adc9b17b4a1cd841d85b400f22ca19e42e1ce2eea1b32b4f",
    "s5_binom_check.py": "2e97b8d58f77e87841a27a3732ea75dbb1c4b928b7e2c947ec555a68b4a49688",
    "s5_sampler_bias.py": "dbc77407f86bd30c0acf54773761ca4a904d786870efbe92432e518d310f7e5a",
    "s1_s5_params_v1.3.json": "0510ba981b394c13262b4e55c8cffbae2bb5daf00810a523073adbe247e25758",
    "results/s5_prereg.json": "60f66c78cec3162e78c4774305bab6bcb9747873d42a11e2e57a1156c7f3d2a5",
    "results/s5_power_equiv.json": "d0456375ce739199ddc6f0a4b61771968d194424d843f500b5e23fe87ed93c85",
    "results/s5_binom_vs_poisson.json": "4296feec3b857f1225201465ed195ba3b42dc49128f29d78ee070d8e61738a93",
    "results/s5_sampler_bias.json": "ee744d8fb2221ea42079a836bb35ffbed222372609a7b008febb7e3a6f8d7ff2",
    "results/s5_code_hashes.json": "b37ccf77acd99a9067298227b17b9564f3a4cb3dc36c765d091c3f14047e56b5",
    "results/S5 预注册审计日志.md": "f89d8b8c5883f9d62b7ca11ed23fa17cd133b106f61b2ce764af4c9ce17f05aa",
    "results/s5_smoke_k16.json": "3f2accea71836d4e5010c2932e1f91cb916f6e778852556ba590a069f248c1e9",
    "results/s5_smoke_k16.cpu.json": "306d955a049fcd7a80d15a173fde8eed37e2b75dd06754f221b976b7b7bcbe54",
    "results/s5_smoke_k40_frozenTgt_lambda3.json":
        "f81b6881be352492af9eb773943c86a72d6dbf229fd7825a92b32c314cae09c3",
    "results/s5_smoke_k40_frozenTgt_lambda3.windows.json":
        "111eb1dab2b1a3e6cf79a6b75e356baf5707b1404260f8ecd8e21c14b50bb355",
    "results/s5_smoke_full.log": "1c07a11d6181674ad48b4b20bd246c424a797aff98b2ea8092c9ae9e0c98e2f9",
    "results/s5_smoke_k40_frozenTgt_lambda3.salt_unrecorded.json":
        "853198506bae9a2ec02f0077457b3c8786c00c6081b1964397ceb1d7fea18089",
}

# 序号 2 冻结件：既不能作为输入，也不能被覆盖
SEQ2_FILES = {
    "results/s5_prereg.json",
    "results/s5_freeze_manifest.sha256",
    "results/s5_SEAL.json",
    "results/S5 预注册审计日志.md",
}

INPUTS = [
    "results/s5_prereg_v3.json",
    "s5_budget_v2r2_1.cu",
    "results/dcu_gfx936/s5_budget_v2r2_1_hip.cpp",
    "s5_analyze_v2r2_1.py",
    "s5_analyze_v2r2_1_selftest.py",
    "s5_equiv_lib.py",
    "s5_prereg_v3_draft_v2r2_1.py",
    "s5_freeze_v3_1.py",
    "results/S5 平台变更裁定记录（R2.3）.md",
    "results/S5 DCU（gfx936）平台移植与等价性验证 D1.md",
    "results/S5 R2.3a 生命周期硬性前置与门槛实现.md",
    "results/dcu_gfx936/dcu_probe_k8.json",
    "results/dcu_gfx936/c8a.json",
    "results/dcu_gfx936/c8b.json",
    "results/dcu_gfx936/m1a.json",
    "results/dcu_gfx936/m1b.json",
    "results/dcu_gfx936/m1c.json",
    "results/dcu_gfx936/k40.json",
    "results/dcu_gfx936/perf_1.json",
    "results/dcu_gfx936/perf_2.json",
    "results/dcu_gfx936/perf_3.json",
]

# ---------------------------------------------------------------- 代码绑定白名单
BINDING_KEY = "code_binding_r2_2_1"
BINDING_FILES = {
    "s5_budget_v2r2_1.cu": "s5_budget_v2r2_1.cu",
    "s5_analyze_v2r2_1.py": "s5_analyze_v2r2_1.py",
    "s5_analyze_v2r2_1_selftest.py": "s5_analyze_v2r2_1_selftest.py",
    "s5_prereg_v3_draft_v2r2_1.py": "s5_prereg_v3_draft_v2r2_1.py",
    "s5_equiv_lib.py（冻结，未改）": "s5_equiv_lib.py",
    "s5_budget_v2r2_1_hip.cpp（DCU 平台源，hipify 产物）": "results/dcu_gfx936/s5_budget_v2r2_1_hip.cpp",
}
BINDING_REMOTE_HASH = {"binary_sha256_dcu_gfx936": "results/dcu_gfx936/s5_budget_v2r2_1_dcu"}
BINDING_SENTINEL = {"binary_sha256_remote_sm89": re.compile(r"^NOT_APPLICABLE_[A-Z_]+$")}
BINDING_PROSE = ("platform_change_reason", "note")

HEX64 = re.compile(r"^[0-9a-f]{64}$")


class Refused(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def refuse_on(cond, code, msg):
    if cond:
        raise Refused(code, msg)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_utc(txt):
    return datetime.strptime(txt, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- 路径安全
def safe_join(root_real, rel):
    """把相对路径解析为 root 真实路径内部的绝对路径；任何逃逸都以拒绝结束。"""
    refuse_on(not isinstance(rel, str) or not rel.strip(), "REFUSED_PATH_INVALID",
              "路径必须是非空字符串：%r" % (rel,))
    refuse_on("\x00" in rel, "REFUSED_PATH_INVALID", "路径含 NUL：%r" % rel)
    refuse_on(os.path.isabs(rel), "REFUSED_PATH_ABSOLUTE", "禁止绝对路径：%r" % rel)
    refuse_on(rel.startswith("~"), "REFUSED_PATH_INVALID", "禁止家目录展开写法：%r" % rel)
    refuse_on(re.match(r"^[A-Za-z]:", rel) is not None, "REFUSED_PATH_ABSOLUTE",
              "禁止盘符路径：%r" % rel)
    norm = os.path.normpath(rel)
    refuse_on(norm in (".", "..") or norm.startswith(".." + os.sep), "REFUSED_PATH_ESCAPE",
              "路径逃逸 root：%r" % rel)
    full = os.path.join(root_real, norm)
    real = os.path.realpath(full)
    refuse_on(real != root_real and not real.startswith(root_real + os.sep),
              "REFUSED_PATH_ESCAPE",
              "解析后落在 root 之外（符号链接或目录链接）：%r → %s" % (rel, real))
    return real


def safe_output(root_real, rel):
    """输出路径：额外拒绝目标本身是符号链接、父目录解析后不在 root 内。"""
    raw = os.path.join(root_real, os.path.normpath(rel))
    refuse_on(os.path.islink(raw), "REFUSED_OUTPUT_IS_SYMLINK",
              "输出目标是符号链接，拒绝沿链接写入：%r" % rel)
    real = safe_join(root_real, rel)
    parent = os.path.dirname(real)
    refuse_on(not os.path.isdir(parent), "REFUSED_PATH_ESCAPE", "父目录不存在：%s" % parent)
    refuse_on(os.path.islink(real), "REFUSED_OUTPUT_IS_SYMLINK",
              "输出目标是符号链接，拒绝沿链接写入：%r" % rel)
    parent_real = os.path.realpath(parent)
    refuse_on(parent_real != root_real and not parent_real.startswith(root_real + os.sep),
              "REFUSED_PATH_ESCAPE", "父目录解析后落在 root 之外：%s" % parent_real)
    return real


def read_text(root_real, rel):
    p = safe_join(root_real, rel)
    try:
        with open(p, encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        raise Refused("REFUSED_IO_ERROR", "读取失败 %s: %s" % (rel, e))
    except UnicodeDecodeError as e:
        raise Refused("REFUSED_IO_ERROR", "非 UTF-8 内容 %s: %s" % (rel, e))


def load_json(root_real, rel):
    txt = read_text(root_real, rel)
    try:
        return json.loads(txt)
    except json.JSONDecodeError as e:
        raise Refused("REFUSED_JSON_INVALID", "%s 不是合法 JSON：%s" % (rel, e))


# ---------------------------------------------------------------- 基本检查
def check_sequence(seq):
    refuse_on(seq != SEQUENCE_REQUIRED, "REFUSED_SEQUENCE",
              "只接受 sequence=%d，收到 %s" % (SEQUENCE_REQUIRED, seq))


def check_isolation(root_real, actual_inputs, prereg_rel):
    """对实际使用的输入集合做隔离检查：清单项 + --prereg 指定的文件。"""
    seq2_real = {safe_join(root_real, p) for p in SEQ2_FILES}
    targets = list(actual_inputs) + [prereg_rel]
    for rel in targets:
        refuse_on(rel in SEQ2_FILES, "REFUSED_INPUT_IS_SEQ2",
                  "输入清单包含序号 2 冻结件：%s" % rel)
        real = safe_join(root_real, rel)
        refuse_on(real in seq2_real, "REFUSED_INPUT_IS_SEQ2",
                  "输入经解析后指向序号 2 冻结件：%s → %s" % (rel, real))


def check_inputs(root_real, paths):
    missing, empty = [], []
    for rel in paths:
        p = safe_join(root_real, rel)
        if not os.path.exists(p):
            missing.append(rel)
        elif os.path.getsize(p) == 0:
            empty.append(rel)
    refuse_on(bool(missing), "REFUSED_MISSING_INPUT", "缺少输入文件：%s" % ", ".join(missing))
    refuse_on(bool(empty), "REFUSED_EMPTY_INPUT", "输入文件为空：%s" % ", ".join(empty))


def check_prereg(prereg, mode):
    refuse_on(not isinstance(prereg, dict), "REFUSED_STRUCTURE_ERROR", "prereg 顶层不是对象")
    if mode == "freeze":
        refuse_on(prereg.get("status") != "FROZEN", "REFUSED_PREREG_NOT_FROZEN",
                  "prereg.status=%r，正式冻结要求 FROZEN" % prereg.get("status"))
        refuse_on(prereg.get("execution_approved") is not True, "REFUSED_PREREG_NOT_APPROVED",
                  "prereg.execution_approved=%r" % (prereg.get("execution_approved"),))
        fat = prereg.get("frozen_at_utc")
        refuse_on(not isinstance(fat, str) or not fat, "REFUSED_PREREG_NOT_FROZEN",
                  "prereg.frozen_at_utc 为空或非字符串")
        try:
            parse_utc(fat)
        except ValueError:
            raise Refused("REFUSED_PREREG_TIME_FORMAT",
                          "prereg.frozen_at_utc 不是 YYYY-MM-DDTHH:MM:SSZ：%r" % (fat,))
    else:
        refuse_on(prereg.get("status") not in ("FROZEN", "DRAFT_FOR_REVIEW"), "REFUSED_PREREG_STATUS",
                  "演练模式只接受 FROZEN 或 DRAFT_FOR_REVIEW，收到 %r" % (prereg.get("status"),))
    refuse_on(prereg.get("sequence_planned") != SEQUENCE_REQUIRED, "REFUSED_PREREG_SEQUENCE_MISMATCH",
              "prereg.sequence_planned=%r，应为 %d"
              % (prereg.get("sequence_planned"), SEQUENCE_REQUIRED))


def check_bindings(root_real, prereg, allow_remote_unverified):
    """显式白名单：未知键拒绝，必需键缺失拒绝，文件缺失拒绝，格式严格。"""
    binding = prereg.get(BINDING_KEY)
    refuse_on(binding is None, "REFUSED_BINDING_BLOCK_MISSING",
              "prereg 缺少 %s 块，代码绑定无法验证" % BINDING_KEY)
    refuse_on(not isinstance(binding, dict) or not binding, "REFUSED_BINDING_BLOCK_MISSING",
              "%s 不是非空对象" % BINDING_KEY)

    allowed = set(BINDING_FILES) | set(BINDING_REMOTE_HASH) | set(BINDING_SENTINEL) | set(BINDING_PROSE)
    unknown = sorted(set(binding) - allowed)
    refuse_on(bool(unknown), "REFUSED_BINDING_UNKNOWN_KEY",
              "绑定块含未声明的键（不允许靠长度启发式跳过）：%s" % ", ".join(unknown))

    missing_keys = sorted(set(BINDING_FILES) - set(binding))
    refuse_on(bool(missing_keys), "REFUSED_BINDING_KEY_MISSING",
              "绑定块缺少必需的文件绑定：%s" % ", ".join(missing_keys))

    problems = []
    for key, rel in BINDING_FILES.items():
        val = binding.get(key)
        if not isinstance(val, str) or not HEX64.match(val):
            problems.append("%s 的值不是 64 位小写十六进制" % key)
            continue
        p = safe_join(root_real, rel)
        if not os.path.exists(p):
            problems.append("%s 的绑定文件不存在：%s" % (key, rel))
            continue
        got = sha256_file(p)
        if got != val:
            problems.append("%s 哈希不符：期望 %s 实际 %s" % (rel, val[:12], got[:12]))

    for key, txt in BINDING_SENTINEL.items():
        if key in binding:
            val = binding[key]
            if not isinstance(val, str) or not txt.match(val):
                problems.append("%s 哨兵值不合规：%r（允许 NOT_APPLICABLE_[A-Z_]+）" % (key, val))

    for key in BINDING_PROSE:
        if key in binding and not isinstance(binding[key], str):
            problems.append("%s 说明性字段必须是字符串" % key)

    remote_notes = []
    for key, rel in BINDING_REMOTE_HASH.items():
        if key not in binding:
            continue
        val = binding[key]
        if not isinstance(val, str) or not HEX64.match(val):
            problems.append("%s 的值不是 64 位小写十六进制" % key)
            continue
        p = safe_join(root_real, rel)
        if os.path.exists(p):
            got = sha256_file(p)
            if got != val:
                problems.append("%s 与本地二进制不符：期望 %s 实际 %s" % (key, val[:12], got[:12]))
        else:
            if not allow_remote_unverified:
                problems.append("%s 记录了哈希但本地无该二进制（%s）；"
                                "如确实无法取得，须显式加 --allow-remote-unverified 并记入降级清单" % (key, rel))
            else:
                remote_notes.append("%s（%s）哈希仅格式校验，二进制不在本地，标记 REMOTE_UNVERIFIED" % (key, rel))

    refuse_on(bool(problems), "REFUSED_BINDING_MISMATCH", "代码绑定校验失败：" + "; ".join(problems))
    return remote_notes


# ---------------------------------------------------------------- 序号 2 冻结链
def verify_seq2_chain(root_real):
    """以固定基准校验序号 2：manifest 哈希、26 条内容、逐条文件、SEAL 哈希与元数据。"""
    mpath = safe_join(root_real, SEQ2_MANIFEST_REL)
    refuse_on(not os.path.exists(mpath), "REFUSED_SEQ2_CHAIN", "找不到序号 2 manifest")
    got_man = sha256_file(mpath)
    refuse_on(got_man != SEQ2_MANIFEST_SHA256, "REFUSED_SEQ2_MANIFEST_HASH",
              "序号 2 manifest 哈希不符：期望 %s 实际 %s（基线被改动）"
              % (SEQ2_MANIFEST_SHA256[:12], got_man[:12]))

    txt = read_text(root_real, SEQ2_MANIFEST_REL)
    lines = txt.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    refuse_on(any(not ln.strip() for ln in lines), "REFUSED_SEQ2_CHAIN",
              "序号 2 manifest 含空行")
    refuse_on(len(lines) != SEQ2_ENTRY_COUNT, "REFUSED_SEQ2_ENTRY_COUNT",
              "序号 2 manifest 条目数=%d，基准为 %d" % (len(lines), SEQ2_ENTRY_COUNT))

    seen, problems = {}, []
    for ln in lines:
        parts = ln.strip().split(None, 1)
        if len(parts) != 2:
            problems.append("无法解析的行：%s" % ln.strip())
            continue
        h, rel = parts[0].lower(), parts[1].lstrip("*").strip()
        if not HEX64.match(h):
            problems.append("哈希格式不合规：%s" % rel)
            continue
        if rel.startswith("./"):
            rel = rel[2:]
        if rel in seen:
            problems.append("重复条目：%s" % rel)
            continue
        seen[rel] = h
    refuse_on(bool(problems), "REFUSED_SEQ2_CHAIN", "序号 2 manifest 结构异常：" + "; ".join(problems[:5]))

    refuse_on(set(seen) != set(SEQ2_EXPECTED), "REFUSED_SEQ2_MANIFEST_CONTENT",
              "序号 2 manifest 路径集合与基准不一致：缺 %s；多 %s"
              % (sorted(set(SEQ2_EXPECTED) - set(seen))[:5], sorted(set(seen) - set(SEQ2_EXPECTED))[:5]))
    diff = [k for k in SEQ2_EXPECTED if seen.get(k) != SEQ2_EXPECTED[k]]
    refuse_on(bool(diff), "REFUSED_SEQ2_MANIFEST_CONTENT",
              "序号 2 manifest 哈希与基准不一致：%s" % ", ".join(diff[:5]))

    bad = []
    for rel, expect in SEQ2_EXPECTED.items():
        p = safe_join(root_real, rel)
        if not os.path.exists(p):
            bad.append("缺失 " + rel)
        elif sha256_file(p) != expect:
            bad.append("哈希不符 " + rel)
    refuse_on(bool(bad), "REFUSED_SEQ2_CHAIN", "序号 2 文件复核失败：%s" % "; ".join(bad[:5]))

    spath = safe_join(root_real, SEQ2_SEAL_REL)
    refuse_on(not os.path.exists(spath), "REFUSED_SEQ2_CHAIN", "找不到序号 2 SEAL")
    got_seal = sha256_file(spath)
    refuse_on(got_seal != SEQ2_SEAL_SHA256, "REFUSED_SEQ2_SEAL_HASH",
              "序号 2 SEAL 哈希不符：期望 %s 实际 %s"
              % (SEQ2_SEAL_SHA256[:12], got_seal[:12]))
    seal_obj = load_json(root_real, SEQ2_SEAL_REL)
    refuse_on(not isinstance(seal_obj, dict), "REFUSED_SEQ2_CHAIN", "序号 2 SEAL 顶层不是对象")
    refuse_on(seal_obj.get("sequence") != SEQ2_SEAL_META["sequence"], "REFUSED_SEQ2_CHAIN",
              "序号 2 SEAL 的 sequence=%r，基准为 %d"
              % (seal_obj.get("sequence"), SEQ2_SEAL_META["sequence"]))
    for key in ("frozen_at_utc", "schema", "manifest_sha256", "manifest_entries"):
        refuse_on(seal_obj.get(key) != SEQ2_SEAL_META[key], "REFUSED_SEQ2_CHAIN",
                  "序号 2 SEAL 的 %s=%r，基准为 %r"
                  % (key, seal_obj.get(key), SEQ2_SEAL_META[key]))
    return SEQ2_ENTRY_COUNT, got_seal


# ---------------------------------------------------------------- 生命周期门槛
def check_container_lifecycle(root_real):
    """形式门槛：只证明证据齐全且自洽，不证明容器事实。调用方必须如此描述它。"""
    code = "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED"
    raw = os.path.join(root_real, os.path.normpath(LIFECYCLE_EVIDENCE_NAME))
    refuse_on(os.path.islink(raw), code, "证据文件是符号链接，拒绝（须为 root 内的真实文件）")
    epath = safe_join(root_real, LIFECYCLE_EVIDENCE_NAME)
    refuse_on(not os.path.exists(epath), code,
              "缺少容器生命周期与持久化证据：%s" % LIFECYCLE_EVIDENCE_NAME)
    ev = load_json(root_real, LIFECYCLE_EVIDENCE_NAME)
    refuse_on(not isinstance(ev, dict), code, "证据文件顶层不是对象")

    need = LIFECYCLE_STR_FIELDS + LIFECYCLE_BOOL_FIELDS + ("verified_at_utc",)
    missing = [k for k in need if k not in ev]
    refuse_on(bool(missing), code, "证据缺少字段：%s" % ", ".join(missing))
    for k in LIFECYCLE_STR_FIELDS:
        refuse_on(not isinstance(ev[k], str) or not ev[k].strip(), code,
                  "字段 %s 必须是非空字符串，实际为 %r" % (k, ev[k]))
    for k in LIFECYCLE_BOOL_FIELDS:
        refuse_on(ev[k] is not True, code, "字段 %s 必须恰为 true，实际为 %r" % (k, ev[k]))

    raw = ev["persistent_storage_path"]
    refuse_on(not os.path.isabs(raw), code, "persistent_storage_path 必须是绝对路径：%r" % raw)
    norm = os.path.normpath(raw)
    refuse_on(norm == "/workspace" or norm.startswith("/workspace" + os.sep), code,
              "persistent_storage_path 落在 /workspace（容器 overlay）：%r" % raw)
    real = os.path.realpath(raw)
    refuse_on(real == "/workspace" or real.startswith("/workspace" + os.sep), code,
              "persistent_storage_path 解析后落在 /workspace（符号链接绕不过）：%r → %s" % (raw, real))
    refuse_on("/containerd/" in real or "/overlay" in real, code,
              "persistent_storage_path 解析后仍在容器 overlay 路径下：%s" % real)

    try:
        ts = parse_utc(ev["verified_at_utc"])
    except (ValueError, TypeError):
        raise Refused(code, "verified_at_utc 不是 YYYY-MM-DDTHH:MM:SSZ：%r" % (ev["verified_at_utc"],))
    age_h = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
    refuse_on(age_h < -0.25, code, "verified_at_utc 位于未来：%s" % ev["verified_at_utc"])
    refuse_on(age_h > LIFECYCLE_MAX_AGE_HOURS, code,
              "证据已陈旧：距今 %.1f h，超过 %d h" % (age_h, LIFECYCLE_MAX_AGE_HOURS))
    return sha256_file(epath), ev, real


# ---------------------------------------------------------------- 锚定记录
ANCHOR_FIELDS = {
    "sequence": int, "seal_file": str, "seal_sha256": str, "frozen_at_utc": str,
    "superseded_sequence": int, "superseded_seal_sha256": str, "manifest_sha256": str,
    "prereg_sha256": str, "tool_sha256": str, "rehearsal": bool,
    "lifecycle_evidence_sha256": (str, type(None)),
    "lifecycle_verified_at_utc": (str, type(None)),
}


def parse_anchor(root_real, rel):
    """返回锚定记录列表；文件不存在返回 []。结构异常一律转 Refused。"""
    p = safe_join(root_real, rel)
    if not os.path.exists(p):
        return [], p
    refuse_on(os.path.islink(p), "REFUSED_ANCHOR_MALFORMED", "锚定记录是符号链接")
    with open(p, "rb") as fh:
        data = fh.read()
    if data:
        refuse_on(not data.endswith(b"\n"), "REFUSED_ANCHOR_NO_TRAILING_NEWLINE",
                  "锚定记录末尾没有换行，追加会拼接成非法 JSON；拒绝而不是自动修补")
    try:
        txt = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Refused("REFUSED_ANCHOR_MALFORMED", "锚定记录不是 UTF-8：%s" % e)
    recs = []
    for i, line in enumerate(txt.split("\n"), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            raise Refused("REFUSED_ANCHOR_MALFORMED", "第 %d 行不是合法 JSON" % i)
        refuse_on(not isinstance(rec, dict), "REFUSED_ANCHOR_MALFORMED",
                  "第 %d 行是合法 JSON 但顶层不是对象（%s）" % (i, type(rec).__name__))
        for k, typ in ANCHOR_FIELDS.items():
            if k not in rec:
                raise Refused("REFUSED_ANCHOR_MALFORMED", "第 %d 行缺字段 %s" % (i, k))
            if not isinstance(rec[k], typ):
                raise Refused("REFUSED_ANCHOR_MALFORMED",
                              "第 %d 行字段 %s 类型不符：%r" % (i, k, rec[k]))
        for k in ("seal_sha256", "superseded_seal_sha256", "manifest_sha256",
                  "prereg_sha256", "tool_sha256"):
            refuse_on(not HEX64.match(rec[k]), "REFUSED_ANCHOR_MALFORMED",
                      "第 %d 行 %s 不是 64 位小写十六进制" % (i, k))
        recs.append(rec)
    return recs, p


def check_anchor_state(root_real, anchor_rel):
    recs, path = parse_anchor(root_real, anchor_rel)
    seq3 = [r for r in recs if r["sequence"] == SEQUENCE_REQUIRED]
    refuse_on(bool(seq3), "REFUSED_ANCHOR_DUPLICATE",
              "锚定记录已存在 sequence=%d" % SEQUENCE_REQUIRED)
    refuse_on(any(r["sequence"] != SEQ_PREV for r in recs), "REFUSED_ANCHOR_MALFORMED",
              "锚定记录含既非序号 2 也非序号 3 的条目")
    return recs, path


# ---------------------------------------------------------------- 状态与写入
def probe_state(root_real, manifest_rel, seal_rel, anchor_rel):
    m = os.path.lexists(os.path.join(root_real, os.path.normpath(manifest_rel)))
    s = os.path.lexists(os.path.join(root_real, os.path.normpath(seal_rel)))
    recs, _ = parse_anchor(root_real, anchor_rel)
    a = any(r["sequence"] == SEQUENCE_REQUIRED for r in recs)
    if not m and not s and not a:
        return "CLEAN"
    if m and not s and not a:
        return "AFTER_MANIFEST"
    if m and s and not a:
        return "AFTER_SEAL"
    if m and s and a:
        return "ANCHORED"
    return "INCONSISTENT"


def atomic_write(root_real, rel, text):
    """同目录临时文件 + fsync + os.replace；目标为符号链接则拒绝。"""
    p = safe_output(root_real, rel)
    d = os.path.dirname(p)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return p


def append_log(root_real, rel, rec):
    p = safe_output(root_real, rel)
    if os.path.exists(p) and os.path.getsize(p) > 0:
        with open(p, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            refuse_on(fh.read(1) != b"\n", "REFUSED_ANCHOR_NO_TRAILING_NEWLINE",
                      "%s 末尾没有换行" % rel)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def append_anchor(root_real, anchor_rel, rec):
    p = safe_output(root_real, anchor_rel)
    line = json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n"
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def collect_manifest(root_real, inputs):
    return [(sha256_file(safe_join(root_real, rel)), rel) for rel in sorted(inputs)]


def build_manifest_text(entries):
    return "".join("%s  %s\n" % (h, rel) for h, rel in entries)


def build_seal(prereg_sha, manifest_sha, prev_seal_sha, tool_sha, rehearsal, lifecycle_gate,
               remote_notes):
    return {
        "schema": "pqb-s5-seal/v3",
        "sequence": SEQUENCE_REQUIRED,
        "rehearsal": bool(rehearsal),
        "frozen_at_utc": now_utc(),
        "prereg_sha256": prereg_sha,
        "manifest_sha256": manifest_sha,
        "platform": "Hygon DCU gfx936 / DTK 26.04 / hipcc 6.3.26113",
        "supersedes": {"sequence": SEQ_PREV, "seal_sha256": prev_seal_sha},
        "self_hash_rule": "SEAL 不含自身哈希；其文件哈希写入外部锚定记录，避免循环哈希",
        "tool": {"name": "s5_freeze_v3_1.py", "sha256": tool_sha},
        "lifecycle_gate": lifecycle_gate,
        "lifecycle_gate_scope": "书面证据门槛：仅证明证据齐全且自洽，不证明容器不会回收或持久化路径真在持久卷上",
        "seq2_baseline": {
            "manifest_sha256": SEQ2_MANIFEST_SHA256,
            "seal_sha256": SEQ2_SEAL_SHA256,
            "entry_count": SEQ2_ENTRY_COUNT,
        },
        "degraded_checks": remote_notes,
    }


def build_anchor_rec(seal_body, seal_rel, seal_sha):
    lg = seal_body.get("lifecycle_gate") or {}
    return {
        "sequence": seal_body["sequence"],
        "seal_file": seal_rel,
        "seal_sha256": seal_sha,
        "frozen_at_utc": seal_body["frozen_at_utc"],
        "superseded_sequence": SEQ_PREV,
        "superseded_seal_sha256": seal_body["supersedes"]["seal_sha256"],
        "manifest_sha256": seal_body["manifest_sha256"],
        "prereg_sha256": seal_body["prereg_sha256"],
        "tool_sha256": seal_body["tool"]["sha256"],
        "rehearsal": seal_body["rehearsal"],
        "lifecycle_evidence_sha256": lg.get("evidence_sha256"),
        "lifecycle_verified_at_utc": lg.get("verified_at_utc"),
    }


# ---------------------------------------------------------------- 主流程
def plan_paths(mode):
    if mode == "rehearsal":
        return (os.path.join(REHEARSAL_DIR, "s5_freeze_manifest_v3_REHEARSAL.sha256"),
                os.path.join(REHEARSAL_DIR, "s5_SEAL_v3_REHEARSAL.json"),
                os.path.join(REHEARSAL_DIR, "S5 SEAL 锚定记录_REHEARSAL.jsonl"))
    return MANIFEST_NAME, SEAL_NAME, ANCHOR_NAME


def acquire_lock(root_real):
    p = os.path.join(root_real, LOCK_NAME)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    fh = open(p, "a+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        raise Refused("REFUSED_CONCURRENT", "另一个 freeze 进程持有锁：%s" % LOCK_NAME)
    return fh


def run_status(root_real, prereg_rel):
    manifest_rel, seal_rel, anchor_rel = plan_paths("freeze")
    st = probe_state(root_real, manifest_rel, seal_rel, anchor_rel)
    print("[state] %s" % st)
    recs, _ = parse_anchor(root_real, anchor_rel)
    print("[anch ] %d 条记录，sequence 值=%s" % (len(recs), [r["sequence"] for r in recs]))
    evp = safe_join(root_real, LIFECYCLE_EVIDENCE_NAME)
    print("[life ] 证据文件%s存在" % ("已" if os.path.exists(evp) else "不"))
    return 0


def run_resolve(root_real, expect_state, prereg_rel):
    """受控收尾：只在实测状态与 --expect-state 完全一致时动作，且只补写锚定行。"""
    manifest_rel, seal_rel, anchor_rel = plan_paths("freeze")
    st = probe_state(root_real, manifest_rel, seal_rel, anchor_rel)
    refuse_on(st != expect_state, "REFUSED_STATE_MISMATCH",
              "实测状态 %s 与 --expect-state %s 不一致" % (st, expect_state))
    refuse_on(st != "AFTER_SEAL", "REFUSED_RESOLVE_UNSUPPORTED",
              "只支持收尾 AFTER_SEAL（manifest 与 SEAL 都在、锚定缺失）；当前 %s" % st)

    prereg = load_json(root_real, prereg_rel)
    check_prereg(prereg, "freeze")
    check_bindings(root_real, prereg, True)
    n, prev_seal = verify_seq2_chain(root_real)
    ev_sha, ev, _ = check_container_lifecycle(root_real)

    seal = load_json(root_real, seal_rel)
    refuse_on(not isinstance(seal, dict), "REFUSED_STRUCTURE_ERROR", "SEAL 顶层不是对象")
    man_p = safe_join(root_real, manifest_rel)
    man_sha = sha256_file(man_p)
    refuse_on(seal.get("manifest_sha256") != man_sha, "REFUSED_STATE_MISMATCH",
              "SEAL 记录的 manifest 哈希与磁盘不符，事务不可信，拒绝收尾")
    refuse_on(seal.get("prereg_sha256") != sha256_file(safe_join(root_real, prereg_rel)),
              "REFUSED_STATE_MISMATCH", "SEAL 记录的 prereg 哈希与磁盘不符")
    refuse_on(seal.get("tool", {}).get("sha256") != sha256_file(safe_join(root_real, "s5_freeze_v3_1.py")),
              "REFUSED_STATE_MISMATCH", "SEAL 记录的工具哈希与当前工具不符")
    refuse_on(seal.get("rehearsal") is True, "REFUSED_RESOLVE_UNSUPPORTED", "演练 SEAL 不得进入正式锚定")

    seal_sha = sha256_file(safe_join(root_real, seal_rel))
    rec = build_anchor_rec(seal, seal_rel, seal_sha)
    append_anchor(root_real, anchor_rel, rec)
    log = {"action": "resolve_partial", "state_before": st, "at_utc": now_utc(),
           "seal_file": seal_rel, "seal_sha256": seal_sha, "manifest_sha256": man_sha,
           "prereg_sha256": seal["prereg_sha256"], "seq2_seal_sha256": prev_seal,
           "lifecycle_evidence_sha256": ev_sha,
           "note": "AFTER_SEAL 中断后受控补写锚定行，未重写任何产物"}
    append_log(root_real, RESOLUTION_LOG, log)
    print("[resolve] 已为既有 SEAL 补写锚定行：%s" % seal_sha)
    return 0


def run(root, mode, seq, prereg_rel, allow_remote_unverified):
    root_real = os.path.realpath(root)
    refuse_on(not os.path.isdir(root_real), "REFUSED_IO_ERROR", "root 不是目录：%s" % root)

    if mode == "status":
        check_sequence(seq)
        return run_status(root_real, prereg_rel)
    if mode == "resolve-partial":
        check_sequence(seq)
        return run_resolve(root_real, PREREG_STATE_HOLDER.get("expect"), prereg_rel)

    check_sequence(seq)
    manifest_rel, seal_rel, anchor_rel = plan_paths(mode)

    # 实际输入集合先构造，再做隔离检查（P0-3）
    inputs = list(INPUTS)
    if prereg_rel != "results/s5_prereg_v3.json":
        inputs = [prereg_rel] + [p for p in inputs if p != "results/s5_prereg_v3.json"]
    check_isolation(root_real, inputs, prereg_rel)
    check_inputs(root_real, inputs)

    n_seq2, prev_seal = verify_seq2_chain(root_real)
    prereg = load_json(root_real, prereg_rel)
    check_prereg(prereg, mode)
    remote_notes = check_bindings(root_real, prereg, allow_remote_unverified or mode == "check")

    lifecycle_gate = None
    if mode == "freeze":
        ev_sha, ev, real_path = check_container_lifecycle(root_real)
        lifecycle_gate = {
            "evidence_file": LIFECYCLE_EVIDENCE_NAME,
            "evidence_sha256": ev_sha,
            "verified_at_utc": ev["verified_at_utc"],
            "verified_by": ev["verified_by"],
            "evidence_source": ev["evidence_source"],
            "persistent_storage_path": ev["persistent_storage_path"],
            "persistent_storage_realpath": real_path,
            "reclaim_policy": ev["reclaim_policy"],
            "idle_suspend_policy": ev["idle_suspend_policy"],
            "max_runtime_policy": ev["max_runtime_policy"],
            "checkpoint_restore_verified": ev["checkpoint_restore_verified"],
        }
        if LIFECYCLE_EVIDENCE_NAME not in inputs:
            inputs.append(LIFECYCLE_EVIDENCE_NAME)
    elif os.path.exists(safe_join(root_real, LIFECYCLE_EVIDENCE_NAME)):
        inputs.append(LIFECYCLE_EVIDENCE_NAME)

    if mode == "rehearsal":
        d = os.path.join(root_real, REHEARSAL_DIR)
        os.makedirs(d, exist_ok=True)
        refuse_on(not os.path.realpath(d).startswith(root_real + os.sep), "REFUSED_PATH_ESCAPE",
                  "演练目录解析后落在 root 之外")

    lock = None
    if mode != "check":
        lock = acquire_lock(root_real)
        for rel in (manifest_rel, seal_rel, anchor_rel):
            safe_output(root_real, rel)
        st = probe_state(root_real, manifest_rel, seal_rel, anchor_rel)
        refuse_on(st == "ANCHORED", "REFUSED_OUTPUT_EXISTS", "序号 3 已完整生成，拒绝重复生成")
        refuse_on(st == "AFTER_SEAL", "REFUSED_STATE_INCOMPLETE",
                  "存在未完成事务（AFTER_SEAL：SEAL 已写、锚定缺失）；"
                  "先用 --mode status 确认，再用 --mode resolve-partial --expect-state AFTER_SEAL 收尾")
        refuse_on(st == "AFTER_MANIFEST", "REFUSED_STATE_INCOMPLETE",
                  "存在未完成事务（AFTER_MANIFEST：只有 manifest）；须人工判定后清理，本工具不自动删除")
        refuse_on(st == "INCONSISTENT", "REFUSED_STATE_INCOMPLETE",
                  "产物状态不一致（缺少 manifest 但已有 SEAL/锚定），须人工介入")
        check_anchor_state(root_real, anchor_rel)

    entries = collect_manifest(root_real, inputs)
    tool_sha = sha256_file(safe_join(root_real, "s5_freeze_v3_1.py"))
    prereg_sha = sha256_file(safe_join(root_real, prereg_rel))

    print("[mode] %s" % mode)
    print("[seq ] %d (supersedes %d)" % (SEQUENCE_REQUIRED, SEQ_PREV))
    print("[seq2] 基准校验通过：manifest %s / 26 条 / SEAL %s"
          % (SEQ2_MANIFEST_SHA256[:12], prev_seal[:12]))
    print("[life] %s" % ("生命周期书面证据通过：%s" % lifecycle_gate["evidence_sha256"][:12]
                         if lifecycle_gate else "%s 模式不校验生命周期门槛" % mode))
    if remote_notes:
        for n in remote_notes:
            print("[degr] %s" % n)
    print("[man ] %s（%d 项）" % (manifest_rel, len(entries)))
    for h, rel in entries:
        print("       %s  %s" % (h, rel))

    if mode == "check":
        print("[dry ] 未写入任何文件（check 模式）")
        if lock:
            lock.close()
        return 0

    man_text = build_manifest_text(entries)
    atomic_write(root_real, manifest_rel, man_text)
    manifest_sha = sha256_file(safe_join(root_real, manifest_rel))
    refuse_on(manifest_sha != hashlib.sha256(man_text.encode("utf-8")).hexdigest(),
              "REFUSED_WRITE_VERIFY", "manifest 写后校验失败")

    seal = build_seal(prereg_sha, manifest_sha, prev_seal, tool_sha, mode == "rehearsal",
                      lifecycle_gate, remote_notes)
    seal_text = json.dumps(seal, ensure_ascii=False, indent=2) + "\n"
    atomic_write(root_real, seal_rel, seal_text)
    seal_sha = sha256_file(safe_join(root_real, seal_rel))
    refuse_on(seal_sha != hashlib.sha256(seal_text.encode("utf-8")).hexdigest(),
              "REFUSED_WRITE_VERIFY", "SEAL 写后校验失败")

    rec = build_anchor_rec(seal, seal_rel, seal_sha)
    append_anchor(root_real, anchor_rel, rec)
    back, _ = parse_anchor(root_real, anchor_rel)
    refuse_on(not any(r["seal_sha256"] == seal_sha for r in back), "REFUSED_WRITE_VERIFY",
              "锚定行写后未读回")

    print("[seal] %s  sha256=%s" % (seal_rel, seal_sha))
    print("[anch] %s += 1 行（sequence=%d，已读回校验）" % (anchor_rel, SEQUENCE_REQUIRED))
    if mode == "rehearsal":
        print("[note] 演练产物，不是冻结件；正式路径与正式锚定记录均未被触碰")
    if lock:
        lock.close()
    return 0


PREREG_STATE_HOLDER = {}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["check", "rehearsal", "freeze", "status", "resolve-partial"],
                    default="check")
    ap.add_argument("--sequence", type=int, default=SEQUENCE_REQUIRED)
    ap.add_argument("--prereg", default="results/s5_prereg_v3.json")
    ap.add_argument("--root", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--expect-state", dest="expect_state", default=None)
    ap.add_argument("--allow-remote-unverified", action="store_true")
    a = ap.parse_args(argv)
    PREREG_STATE_HOLDER["expect"] = a.expect_state
    try:
        if a.mode == "resolve-partial" and a.expect_state is None:
            raise Refused("REFUSED_STATE_MISMATCH", "resolve-partial 必须给出 --expect-state")
        return run(a.root, a.mode, a.sequence, a.prereg, a.allow_remote_unverified)
    except Refused as e:
        print("REFUSED %s: %s" % (e.code, e.msg), file=sys.stderr)
        return 3
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
        print("REFUSED REFUSED_IO_ERROR: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 3
    except (KeyError, TypeError, ValueError) as e:
        print("REFUSED REFUSED_STRUCTURE_ERROR: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 3
    except Exception as e:  # 兜底：不向外抛 traceback
        print("REFUSED REFUSED_UNEXPECTED: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())