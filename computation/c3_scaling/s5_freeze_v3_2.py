#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3_2.py — S5 序号 3（DCU）冻结工具，R2.3c 修订版

本文件替代 s5_freeze_v3.py（95e36974…）。替代原因：审核方对 v3 作出「未通过源码审计」判定，
指出序号 2 冻结链验证不足、路径未限制在 root 内、锚定记录可触发未处理异常等问题。
v3 原文件保留不动，作为审计历史；本文件是新的审核对象。

R2.3c 修订（审核方对 v3_1 = 5e5b9049… 判定「暂不通过」，指出 4 项 P0 + 3 项应处理）：

P0-6 恢复流程并发：resolve-partial 与 freeze 使用同一把独占锁，且在读取任何状态之前获取；
     status 持共享锁。锁经 finally 释放，异常路径不遗留。
P0-7 恢复流程完整性：resolve-partial 不再只验证「SEAL 与磁盘 manifest 互相引用」，而是重跑与
     freeze 等价的核验——SEAL 固定字段（schema/sequence/rehearsal/supersedes/frozen_at_utc/
     tool）、序号 2 SEAL 引用、生命周期证据哈希与责任字段、以及「按预期输入集合复算的
     manifest 文本」与磁盘 manifest 逐字节一致。任一不符即 REFUSED_SEAL_UNTRUSTED。
P0-8 锁文件安全：锁目录 realpath 必须在 root 内；锁文件不得是符号链接；以 O_NOFOLLOW 打开；
     fstat 必须是普通文件且 st_nlink==1（拒绝硬链接共享 inode）；打开后与 lstat 的 dev/ino 复核，
     防止打开过程中被替换。
P0-9 锚定路径符号链接检查顺序：parse_anchor() 先在未解析路径上 islink，再做 safe_join()，
     否则检查的是解析后的真实目标，root 内的符号链接别名会被漏过。

P1-4 状态分层：status 同时报告 presence_state（文件是否存在）与 integrity_state（锚定行与磁盘
     SEAL/manifest/工具哈希、序号 2 固定基准是否吻合）。ANCHORED 只表示三者都在，不等于校验通过。
P1-5 序号 2 历史锚定行：若锚定文件内出现 sequence=2 的行，其 seal_sha256 / manifest_sha256 /
     prereg_sha256 必须等于固定基准，否则拒绝。当前 results/ 下不存在该锚定文件，工具因此
     不得声称序号 2「已锚定」。
P1-6 绑定必需键：binary_sha256_dcu_gfx936 与 binary_sha256_remote_sm89 一并列为必需键，缺任一项
     即拒绝，不再「键存在才校验」。DCU 二进制若在本地则并入 manifest 并在 SEAL 的
     optional_binaries 记 IN_MANIFEST；不在本地记 ABSENT_LOCAL，恢复流程核对二者一致。
P1-7 目录持久化：锚定追加与处理日志追加后对父目录 fsync；追加前重新确认末尾换行。

未变的限制（不得被本文件的新增措辞掩盖）：safe_join 校验与 open 之间仍有 TOCTOU 窗口；
flock 是 advisory，网络文件系统上可能无效；生命周期门槛仍是书面证据门槛，不是容器事实证明；
工具自证上限仍是审核方手上那份源码哈希。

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
P1-2 并发与原子性：freeze/rehearsal/resolve-partial 全程持有独占 flock，status 持共享 flock；
     产物用同目录临时文件 + fsync + os.replace；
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
import stat
import sys
import tempfile
from datetime import datetime, timezone

SEQUENCE_REQUIRED = 3
SEQ_PREV = 2

TOOL_NAME = "s5_freeze_v3_2.py"
TOOL_REL = "s5_freeze_v3_2.py"
SEAL_SCHEMA = "pqb-s5-seal/v3"
PREREG_DEFAULT = "results/s5_prereg_v3.json"
PLATFORM = "Hygon DCU gfx936 / DTK 26.04 / hipcc 6.3.26113"
GATE_SCOPE = ("书面证据门槛：仅证明证据齐全且自洽，"
              "不证明容器不会回收或持久化路径真在持久卷上")

MANIFEST_NAME = "results/s5_freeze_manifest_v3.sha256"
SEAL_NAME = "results/s5_SEAL_v3.json"
ANCHOR_NAME = "results/S5 SEAL 锚定记录.jsonl"
REHEARSAL_DIR = "results/_rehearsal_seq3"
LOCK_NAME = "results/.s5_freeze_v3_2.lock"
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
SEQ2_BASELINE = {"manifest_sha256": "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76",
                 "seal_sha256": "366467fec97b0ff2eccd5dda8e0cce4b9b7f3aae46c859021c656549b58650b8",
                 "entry_count": 26}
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
    "s5_freeze_v3_2.py",
    "s5_freeze_v3_2_selftest.py",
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
BINDING_REQUIRED = set(BINDING_FILES) | set(BINDING_REMOTE_HASH) | set(BINDING_SENTINEL)

# DCU 二进制若在本地，则并入 manifest；不在本地则只由绑定哈希与降级清单记录
MANIFEST_OPTIONAL_BINARIES = {
    "binary_sha256_dcu_gfx936": "results/dcu_gfx936/s5_budget_v2r2_1_dcu",
}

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


def resolve_inputs(root_real, prereg_rel):
    """构造实际输入集合。freeze 与 resolve-partial 必须由同一函数得到同一结果。"""
    ordered = []
    if prereg_rel != PREREG_DEFAULT:
        ordered.append(prereg_rel)
    for rel in INPUTS:
        if rel == PREREG_DEFAULT and prereg_rel != PREREG_DEFAULT:
            continue
        ordered.append(rel)
    out, seen = [], set()
    for rel in ordered:
        if rel not in seen:
            seen.add(rel)
            out.append(rel)
    for rel in [LIFECYCLE_EVIDENCE_NAME] + list(MANIFEST_OPTIONAL_BINARIES.values()):
        if rel in seen:
            continue
        seen.add(rel)
        if os.path.exists(safe_join(root_real, rel)):
            out.append(rel)
    return out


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

    missing_keys = sorted(BINDING_REQUIRED - set(binding))
    refuse_on(bool(missing_keys), "REFUSED_BINDING_KEY_MISSING",
              "绑定块缺少必需键（文件绑定 / DCU 二进制哈希 / sm_89 哨兵）：%s"
              % ", ".join(missing_keys))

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
        val = binding.get(key)
        if not isinstance(val, str) or not txt.match(val):
            problems.append("%s 哨兵值不合规：%r（必需键，允许 NOT_APPLICABLE_[A-Z_]+）"
                            % (key, val))

    for key in BINDING_PROSE:
        if key in binding and not isinstance(binding[key], str):
            problems.append("%s 说明性字段必须是字符串" % key)

    remote_notes = []
    for key, rel in BINDING_REMOTE_HASH.items():
        val = binding.get(key)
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
    raw = os.path.join(root_real, os.path.normpath(rel))
    refuse_on(os.path.islink(raw), "REFUSED_ANCHOR_MALFORMED",
              "锚定记录是符号链接（在未解析路径上判定）：%s" % rel)
    p = safe_join(root_real, rel)
    if not os.path.exists(p):
        return [], p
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
    for r in recs:
        refuse_on(r["seal_sha256"] != SEQ2_SEAL_SHA256, "REFUSED_ANCHOR_BASELINE",
                  "序号 2 锚定行的 seal_sha256 与固定基准不符：%s" % r["seal_sha256"][:12])
        refuse_on(r["manifest_sha256"] != SEQ2_MANIFEST_SHA256, "REFUSED_ANCHOR_BASELINE",
                  "序号 2 锚定行的 manifest_sha256 与固定基准不符")
        refuse_on(r["prereg_sha256"] != SEQ2_EXPECTED["results/s5_prereg.json"],
                  "REFUSED_ANCHOR_BASELINE", "序号 2 锚定行的 prereg_sha256 与固定基准不符")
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


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_trailing_newline(path, rel):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as fh:
            fh.seek(-1, os.SEEK_END)
            refuse_on(fh.read(1) != b"\n", "REFUSED_ANCHOR_NO_TRAILING_NEWLINE",
                      "%s 末尾没有换行，追加会拼接成非法 JSON" % rel)


def append_log(root_real, rel, rec):
    p = safe_output(root_real, rel)
    _require_trailing_newline(p, rel)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    fsync_dir(os.path.dirname(p))


def append_anchor(root_real, anchor_rel, rec):
    p = safe_output(root_real, anchor_rel)
    _require_trailing_newline(p, anchor_rel)
    line = json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n"
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    fsync_dir(os.path.dirname(p))


def collect_manifest(root_real, inputs):
    return [(sha256_file(safe_join(root_real, rel)), rel) for rel in sorted(inputs)]


def build_manifest_text(entries):
    return "".join("%s  %s\n" % (h, rel) for h, rel in entries)


def build_seal(ctx):
    return {
        "schema": SEAL_SCHEMA,
        "sequence": SEQUENCE_REQUIRED,
        "rehearsal": bool(ctx["rehearsal"]),
        "frozen_at_utc": now_utc(),
        "prereg_sha256": ctx["prereg_sha"],
        "manifest_sha256": ctx["manifest_sha"],
        "manifest_entry_count": ctx["manifest_count"],
        "platform": PLATFORM,
        "supersedes": {"sequence": SEQ_PREV, "seal_sha256": ctx["prev_seal_sha"]},
        "self_hash_rule": "SEAL 不含自身哈希；其文件哈希写入外部锚定记录，避免循环哈希",
        "tool": {"name": TOOL_NAME, "sha256": ctx["tool_sha"]},
        "lifecycle_gate": ctx["lifecycle_gate"],
        "lifecycle_gate_scope": GATE_SCOPE,
        "seq2_baseline": dict(SEQ2_BASELINE),
        "optional_binaries": ctx["optional_binaries"],
        "degraded_checks": ctx["remote_notes"],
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


def acquire_lock(root_real, exclusive=True):
    """安全取锁：锁目录必须在 root 内；锁文件不得是符号链接或与他文件共享 inode。"""
    d_raw = os.path.join(root_real, os.path.dirname(os.path.normpath(LOCK_NAME)))
    refuse_on(not os.path.isdir(d_raw), "REFUSED_LOCK_UNSAFE", "锁目录不存在：%s" % d_raw)
    d_real = os.path.realpath(d_raw)
    refuse_on(d_real != root_real and not d_real.startswith(root_real + os.sep),
              "REFUSED_LOCK_UNSAFE", "锁目录解析后落在 root 之外：%s" % d_real)
    raw = os.path.join(root_real, os.path.normpath(LOCK_NAME))
    refuse_on(os.path.islink(raw), "REFUSED_LOCK_UNSAFE", "锁文件是符号链接：%s" % LOCK_NAME)
    try:
        fd = os.open(raw, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as e:
        raise Refused("REFUSED_LOCK_UNSAFE", "无法安全打开锁文件 %s：%s" % (LOCK_NAME, e))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Refused("REFUSED_LOCK_UNSAFE", "锁文件不是普通文件：%s" % LOCK_NAME)
    if st.st_nlink != 1:
        os.close(fd)
        raise Refused("REFUSED_LOCK_UNSAFE",
                      "锁文件有 %d 个硬链接，不排除与其他文件共享 inode：%s"
                      % (st.st_nlink, LOCK_NAME))
    lst = os.lstat(raw)
    if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)
        raise Refused("REFUSED_LOCK_UNSAFE", "锁文件在打开过程中被替换：%s" % LOCK_NAME)
    fh = os.fdopen(fd, "r+")
    try:
        fcntl.flock(fh.fileno(),
                    (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        raise Refused("REFUSED_CONCURRENT",
                      "另一个 freeze/resolve 进程持有锁：%s" % LOCK_NAME)
    return fh


class LockGuard(object):
    def __init__(self, fh):
        self.fh = fh

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        self.fh.close()
        return False


def hold_lock(root_real, exclusive=True):
    return LockGuard(acquire_lock(root_real, exclusive=exclusive))


def anchor_integrity_problems(root_real, manifest_rel, seal_rel, anchor_rel):
    """锚定行与磁盘产物、与序号 2 固定基准的关系是否真的吻合。"""
    recs, _ = parse_anchor(root_real, anchor_rel)
    probs = []
    for r in recs:
        if r["sequence"] == SEQ_PREV:
            if r["seal_sha256"] != SEQ2_SEAL_SHA256:
                probs.append("序号 2 锚定行的 seal_sha256 与固定基准不符")
            if r["manifest_sha256"] != SEQ2_MANIFEST_SHA256:
                probs.append("序号 2 锚定行的 manifest_sha256 与固定基准不符")
            continue
        sp = safe_join(root_real, seal_rel)
        mp = safe_join(root_real, manifest_rel)
        if not os.path.exists(sp):
            probs.append("锚定行声称 seq3 已锚定，但 SEAL 文件不存在")
        elif r["seal_sha256"] != sha256_file(sp):
            probs.append("锚定行 seal_sha256 与磁盘 SEAL 不符")
        if not os.path.exists(mp):
            probs.append("锚定行声称 seq3 已锚定，但 manifest 不存在")
        elif r["manifest_sha256"] != sha256_file(mp):
            probs.append("锚定行 manifest_sha256 与磁盘 manifest 不符")
        if r["tool_sha256"] != sha256_file(safe_join(root_real, TOOL_REL)):
            probs.append("锚定行 tool_sha256 与当前工具不符")
        if r["superseded_seal_sha256"] != SEQ2_SEAL_SHA256:
            probs.append("锚定行 superseded_seal_sha256 与序号 2 固定基准不符")
        if r["rehearsal"] is not False:
            probs.append("锚定行 rehearsal 不是 false")
    return probs


def run_status(root_real):
    """只读。presence 与 integrity 分成两层报告：存在不等于校验通过。"""
    manifest_rel, seal_rel, anchor_rel = plan_paths("freeze")
    presence = probe_state(root_real, manifest_rel, seal_rel, anchor_rel)
    recs, apath = parse_anchor(root_real, anchor_rel)
    print("[presence ] %s" % presence)
    print("[anchors  ] %d 条记录，sequence=%s，文件%s存在"
          % (len(recs), [r["sequence"] for r in recs],
             "已" if os.path.exists(apath) else "不"))
    evp = safe_join(root_real, LIFECYCLE_EVIDENCE_NAME)
    print("[lifecycle] 证据文件%s存在" % ("已" if os.path.exists(evp) else "不"))
    if not recs:
        print("[integrity] NO_ANCHOR_RECORD：无任何锚定行，「已锚定」没有外部依据")
        return 0
    probs = anchor_integrity_problems(root_real, manifest_rel, seal_rel, anchor_rel)
    if probs:
        print("[integrity] FAIL：%d 项不一致" % len(probs))
        for p in probs:
            print("            - %s" % p)
        print("[note     ] presence=ANCHORED 只表示文件都在；integrity=FAIL 表示关系不成立")
        return 1
    print("[integrity] OK：锚定行与磁盘 SEAL/manifest/工具哈希及序号 2 固定基准一致")
    return 0


def verify_seal_for_anchor(root_real, seal, prereg_rel, entries, prev_seal_sha,
                           ev_sha, ev, ev_real, remote_notes, optional_binaries):
    """恢复流程的核心：SEAL 必须能通过一次与 freeze 等价的核验，才允许补写锚定行。"""

    def fail(msg):
        raise Refused("REFUSED_SEAL_UNTRUSTED", msg)

    if not isinstance(seal, dict):
        fail("SEAL 顶层不是对象")
    if seal.get("schema") != SEAL_SCHEMA:
        fail("SEAL schema=%r，应为 %r" % (seal.get("schema"), SEAL_SCHEMA))
    if seal.get("sequence") != SEQUENCE_REQUIRED:
        fail("SEAL sequence=%r，应为 %d" % (seal.get("sequence"), SEQUENCE_REQUIRED))
    if seal.get("rehearsal") is not False:
        fail("SEAL rehearsal=%r，正式锚定要求 false" % (seal.get("rehearsal"),))

    sup = seal.get("supersedes")
    if not isinstance(sup, dict):
        fail("SEAL supersedes 不是对象")
    if sup.get("sequence") != SEQ_PREV:
        fail("SEAL supersedes.sequence=%r，应为 %d" % (sup.get("sequence"), SEQ_PREV))
    if sup.get("seal_sha256") != prev_seal_sha:
        fail("SEAL supersedes.seal_sha256 与实测序号 2 SEAL 不符：%r vs %s"
             % (sup.get("seal_sha256"), prev_seal_sha))

    try:
        parse_utc(seal.get("frozen_at_utc") or "")
    except (ValueError, TypeError):
        fail("SEAL frozen_at_utc 不可解析：%r" % (seal.get("frozen_at_utc"),))

    tool = seal.get("tool")
    if not isinstance(tool, dict):
        fail("SEAL tool 不是对象")
    if tool.get("name") != TOOL_NAME:
        fail("SEAL tool.name=%r，应为 %r" % (tool.get("name"), TOOL_NAME))
    if tool.get("sha256") != sha256_file(safe_join(root_real, TOOL_REL)):
        fail("SEAL 记录的工具哈希与当前工具不符（工具已被改动，事务不可信）")
    if seal.get("prereg_sha256") != sha256_file(safe_join(root_real, prereg_rel)):
        fail("SEAL 记录的 prereg 哈希与磁盘不符")

    man_bytes = build_manifest_text(entries).encode("utf-8")
    if seal.get("manifest_sha256") != hashlib.sha256(man_bytes).hexdigest():
        fail("SEAL 记录的 manifest 哈希与「按预期输入集合复算」的 manifest 不符")
    if seal.get("manifest_entry_count") != len(entries):
        fail("SEAL 记录的 manifest 条目数=%r，复算为 %d"
             % (seal.get("manifest_entry_count"), len(entries)))
    with open(safe_join(root_real, MANIFEST_NAME), "rb") as fh:
        if fh.read() != man_bytes:
            fail("磁盘 manifest 与「按预期输入集合复算」的结果不同"
                 "（可能被换成哈希自洽但内容不符的清单）")

    gate = seal.get("lifecycle_gate")
    if not isinstance(gate, dict):
        fail("SEAL lifecycle_gate 不是对象")
    for key, want in (("evidence_file", LIFECYCLE_EVIDENCE_NAME),
                      ("evidence_sha256", ev_sha),
                      ("verified_at_utc", ev["verified_at_utc"]),
                      ("verified_by", ev["verified_by"]),
                      ("persistent_storage_realpath", ev_real),
                      ("checkpoint_restore_verified", True)):
        if gate.get(key) != want:
            fail("SEAL lifecycle_gate.%s=%r，与当前证据 %r 不符" % (key, gate.get(key), want))
    if seal.get("seq2_baseline") != SEQ2_BASELINE:
        fail("SEAL seq2_baseline 与固定基准不符")
    if seal.get("optional_binaries") != optional_binaries:
        fail("SEAL optional_binaries=%r，与本次复算 %r 不符（本地二进制收录状态变了）"
             % (seal.get("optional_binaries"), optional_binaries))
    if seal.get("degraded_checks") != remote_notes:
        fail("SEAL 的降级清单与本次重新核对结果不符（远端二进制核实状态变了）")
    scope = seal.get("lifecycle_gate_scope")
    if not isinstance(scope, str) or not scope.strip():
        fail("SEAL lifecycle_gate_scope 缺失（不得把书面证据门槛表述成事实证明）")


def run_resolve(root_real, expect_state, prereg_rel, allow_remote_unverified):
    """受控收尾：只在实测状态与 --expect-state 一致时动作，且只补写锚定行。

    调用方（run）已持有独占锁；本函数的读状态、读文件、追加全部在锁内完成。
    """
    manifest_rel, seal_rel, anchor_rel = plan_paths("freeze")
    st = probe_state(root_real, manifest_rel, seal_rel, anchor_rel)
    refuse_on(st != expect_state, "REFUSED_STATE_MISMATCH",
              "实测状态 %s 与 --expect-state %s 不一致" % (st, expect_state))
    refuse_on(st != "AFTER_SEAL", "REFUSED_RESOLVE_UNSUPPORTED",
              "只支持收尾 AFTER_SEAL（manifest 与 SEAL 都在、锚定缺失）；当前 %s" % st)

    inputs = resolve_inputs(root_real, prereg_rel)
    check_isolation(root_real, inputs, prereg_rel)
    check_inputs(root_real, inputs)
    _, prev_seal = verify_seq2_chain(root_real)
    prereg = load_json(root_real, prereg_rel)
    check_prereg(prereg, "freeze")
    remote_notes = check_bindings(root_real, prereg, allow_remote_unverified)
    ev_sha, ev, ev_real = check_container_lifecycle(root_real)
    entries = collect_manifest(root_real, inputs)
    optional_binaries = {rel: ("IN_MANIFEST" if rel in inputs else "ABSENT_LOCAL")
                         for rel in MANIFEST_OPTIONAL_BINARIES.values()}

    seal = load_json(root_real, seal_rel)
    verify_seal_for_anchor(root_real, seal, prereg_rel, entries, prev_seal,
                           ev_sha, ev, ev_real, remote_notes, optional_binaries)
    check_anchor_state(root_real, anchor_rel)

    seal_sha = sha256_file(safe_join(root_real, seal_rel))
    rec = build_anchor_rec(seal, seal_rel, seal_sha)
    append_anchor(root_real, anchor_rel, rec)
    back, _ = parse_anchor(root_real, anchor_rel)
    refuse_on(not any(r["seal_sha256"] == seal_sha for r in back), "REFUSED_WRITE_VERIFY",
              "锚定行写后未读回")
    log = {"action": "resolve_partial", "state_before": st, "at_utc": now_utc(),
           "seal_file": seal_rel, "seal_sha256": seal_sha,
           "manifest_sha256": seal["manifest_sha256"],
           "prereg_sha256": seal["prereg_sha256"], "seq2_seal_sha256": prev_seal,
           "lifecycle_evidence_sha256": ev_sha,
           "note": "AFTER_SEAL 中断后受控补写锚定行，未重写任何产物；已重跑与 freeze 等价的核验"}
    append_log(root_real, RESOLUTION_LOG, log)
    print("[resolve] 已为既有 SEAL 补写锚定行：%s" % seal_sha)
    print("[resolve] 核验：SEAL 固定字段 / 序号 2 引用 / 生命周期证据 / manifest 与预期输入逐字节一致")
    return 0


def run(root, mode, seq, prereg_rel, allow_remote_unverified, expect_state):
    root_real = os.path.realpath(root)
    refuse_on(not os.path.isdir(root_real), "REFUSED_IO_ERROR", "root 不是目录：%s" % root)

    check_sequence(seq)

    if mode == "status":
        with hold_lock(root_real, exclusive=False):
            return run_status(root_real)
    if mode == "resolve-partial":
        refuse_on(expect_state is None, "REFUSED_STATE_MISMATCH",
                  "resolve-partial 必须给出 --expect-state")
        with hold_lock(root_real, exclusive=True):
            return run_resolve(root_real, expect_state, prereg_rel, allow_remote_unverified)

    manifest_rel, seal_rel, anchor_rel = plan_paths(mode)

    # 实际输入集合先构造，再做隔离检查（P0-3）；与 resolve-partial 共用同一函数
    inputs = resolve_inputs(root_real, prereg_rel)
    check_isolation(root_real, inputs, prereg_rel)
    check_inputs(root_real, inputs)

    _, prev_seal = verify_seq2_chain(root_real)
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
        # 证据文件是否进入 manifest 由 resolve_inputs() 统一决定，此处不再另行追加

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
    optional_binaries = {rel: ("IN_MANIFEST" if rel in inputs else "ABSENT_LOCAL")
                         for rel in MANIFEST_OPTIONAL_BINARIES.values()}
    tool_sha = sha256_file(safe_join(root_real, TOOL_REL))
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

    seal = build_seal({
        "prereg_sha": prereg_sha, "manifest_sha": manifest_sha,
        "manifest_count": len(entries), "prev_seal_sha": prev_seal, "tool_sha": tool_sha,
        "rehearsal": mode == "rehearsal", "lifecycle_gate": lifecycle_gate,
        "remote_notes": remote_notes, "optional_binaries": optional_binaries,
    })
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
    try:
        return run(a.root, a.mode, a.sequence, a.prereg, a.allow_remote_unverified,
                   a.expect_state)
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