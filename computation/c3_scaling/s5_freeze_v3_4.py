#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S5（序列 3）冻结工具 v3.4

设计依据：v3_3 Design Revision 6 + 修订 A-1（处理日志性质）+ v3_4 修订 P0-1
（freeze 的存在性前置闸门，见 run_freeze 的 P0 段）。设计冻结候选。
代码处于分段审查中；审查通过前不得用于任何正式冻结。

四个模式的职责边界
  freeze  —— 只推进到 AFTER_SEAL，打印候选 SEAL 哈希后停止，不写 anchor
  commit  —— 唯一的锚定入口；强制外部哈希，三方相等才写 anchor
  abandon —— 仅 INTENT_ONLY / AFTER_MANIFEST 可用；SEAL 已存在即禁止
  status  —— 只读；DIRECTORY_STATE / ACTIVE_TRANSACTION_STATE / LAST_TERMINAL_STATE
             分列输出，DISK_INTEGRITY 与 ANCHOR_CHAIN 分开

三条不可违反的实现约束
  1) 期望值只能来自三处：模块常量、意图记录、按输入复算。绝不来自被检查的文件本身。
  2) 正式产物只经 dirfd 写入。_prepared.json 的发布必须用 link 的 no-replace 语义，
     禁止 os.replace（它允许覆盖已有证据）。
  3) 任何能力不支持（dirfd / O_NOFOLLOW / 目录 flock / link）一律拒绝运行，不降级。
"""

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat as statmod
import sys
import tempfile
from datetime import datetime, timezone

# fcntl 只存在于 POSIX。缺它时不在模块加载阶段炸掉，而是置位标志，
# 由第 2 段的平台能力探测统一返回 REFUSED_PLATFORM_UNSUPPORTED（退出码 3）。
try:
    import fcntl
    _HAVE_FCNTL = True
except ImportError:  # pragma: no cover - 目标环境为 POSIX
    fcntl = None
    _HAVE_FCNTL = False

# ---------------------------------------------------------------------------
# 1. 设计常量（冻结；生成与校验共用同一份，禁止在别处另写字面量）
# ---------------------------------------------------------------------------

SEQUENCE_REQUIRED = 3
SEQ_PREV = 2

TOOL_NAME = "s5_freeze_v3_4.py"
SEAL_SCHEMA = "pqb-s5-seal/v3.3"
PLATFORM = "Hygon DCU gfx936 / DTK 26.04 / hipcc 6.3.26113"
GATE_SCOPE = ("书面证据门槛：仅证明证据齐全且自洽，"
              "不证明容器不会回收或持久化路径真在持久卷上")
SELF_HASH_RULE = "SEAL 不含自身哈希；其文件哈希写入外部锚定记录，避免循环哈希"

PREPARED_SCHEMA = "pqb-s5-abandon/v1"

# ---------------------------------------------------------------------------
# 2. 路径常量（全部相对 c3_scaling 根，写入一律经 dirfd）
# ---------------------------------------------------------------------------

RES_DIR = "results"

INTENT_REL = "results/_s5_txn_intent.jsonl"
TERMINAL_REL = "results/_s5_txn_terminal.jsonl"
BINDING_REL = "results/_s5_txn_binding.jsonl"
ARCHIVE_ROOT_REL = "results/_abandoned_seq3"
REHEARSAL_ROOT_REL = "results/_rehearsal_seq3"

MANIFEST_REL = "results/s5_freeze_manifest_v3.sha256"
SEAL_REL = "results/s5_SEAL_v3.json"
ANCHOR_REL = "results/S5 SEAL 锚定记录.jsonl"
RESOLUTION_LOG_REL = "results/S5 未完成事务处理日志.jsonl"
LIFECYCLE_REL = "results/s5_container_lifecycle_evidence.json"
PREREG_DEFAULT_REL = "results/s5_prereg_v3.json"

PREPARED_NAME = "_prepared.json"
PREPARED_TMP_NAME = "_prepared.json.tmp"
ARCHIVED_MANIFEST_NAME = "manifest.sha256"

# 序号 2 固定基准（FROZEN，任何版本不得重算或改写）
SEQ2_MANIFEST_REL = "results/s5_freeze_manifest.sha256"
SEQ2_SEAL_REL = "results/s5_SEAL.json"
SEQ2_MANIFEST_SHA256 = "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76"
SEQ2_SEAL_SHA256 = "366467fec97b0ff2eccd5dda8e0cce4b9b7f3aae46c859021c656549b58650b8"
SEQ2_ENTRY_COUNT = 26
SEQ2_SEAL_META = {
    "sequence": 2,
    "frozen_at_utc": "2026-12-07T06:04:49+00:00",
    "schema": "PQB-C3-S5-SEAL/1.0",
    "manifest_sha256": SEQ2_MANIFEST_SHA256,
    "manifest_entries": SEQ2_ENTRY_COUNT,
}
# 序号 2 的 26 项文件基准表与本段无关，随第 6 段（SEAL 与序号 2 校验）一并提交。

# ---------------------------------------------------------------------------
# 3. 状态枚举（Rev-4 P0-1：三层分列，互不推导）
# ---------------------------------------------------------------------------

DIR_CLEAN = "CLEAN"
DIR_ACTIVE = "ACTIVE"
DIR_INCONSISTENT = "INCONSISTENT"
DIRECTORY_STATES = frozenset({DIR_CLEAN, DIR_ACTIVE, DIR_INCONSISTENT})

ST_NONE = "NONE"
ST_INTENT_ONLY = "INTENT_ONLY"
ST_AFTER_MANIFEST = "AFTER_MANIFEST"
ST_ABANDON_PREPARE_INCOMPLETE = "ABANDON_PREPARE_INCOMPLETE"
ST_ABANDON_PUBLISH_LINKED = "ABANDON_PUBLISH_LINKED"
ST_ABANDON_PREPARED = "ABANDON_PREPARED"
ST_RESUMABLE_ABANDON = "RESUMABLE_ABANDON"
ST_AFTER_SEAL = "AFTER_SEAL"
# 锚定行已写出、COMMITTED 终态尚未写出：commit 中断的唯一可续做状态。
# 它与 INCONSISTENT 分开，因为"缺一条终态"和"证据互相矛盾"处置不同：
# 前者可以按外部哈希续做，后者必须立刻停下等人工判断。
ST_AFTER_ANCHOR = "AFTER_ANCHOR"
ST_INCONSISTENT = "INCONSISTENT"
ACTIVE_STATES = frozenset({
    ST_NONE, ST_INTENT_ONLY, ST_AFTER_MANIFEST,
    ST_ABANDON_PREPARE_INCOMPLETE, ST_ABANDON_PUBLISH_LINKED,
    ST_ABANDON_PREPARED, ST_RESUMABLE_ABANDON, ST_AFTER_SEAL,
    ST_AFTER_ANCHOR, ST_INCONSISTENT,
})
# 意图记录允许的前置状态：与 ACTIVE_STATES 不是同一个集合。
# 意图写在事务之前，它声明的是"我开始之前目录处于什么状态"，因此合法取值是
# 目录级状态 CLEAN，而不是事务级状态 NONE。把两者混用会让 prev_state 既可能
# 表示"无活动事务"又可能表示"状态未知"，这正是需要避免的歧义。
# ST_NONE 的含义固定为"没有可归属的活动事务"，不表示"没有可识别状态"。
INTENT_PREV_STATES = frozenset({DIR_CLEAN})

# abandon 允许的原始前置状态：只允许"还没写出 SEAL"的两个状态。
# ABANDON_PREPARE_INCOMPLETE / PUBLISH_LINKED / PREPARED / RESUMABLE_ABANDON 是
# abandon 自身的中间进度，不能当作原事务的 prev_state 写进证据；
# AFTER_SEAL 更不允许——SEAL 一旦写出，放弃会抹掉可能已被外部记录的承诺。
ABANDONABLE_PREV_STATES = frozenset({ST_INTENT_ONLY, ST_AFTER_MANIFEST})

# 未关闭的活动态（NONE 与 INCONSISTENT 不属于"一个可续做的正常活动事务"）
IN_PROGRESS_STATES = frozenset({
    ST_INTENT_ONLY, ST_AFTER_MANIFEST, ST_ABANDON_PREPARE_INCOMPLETE,
    ST_ABANDON_PUBLISH_LINKED, ST_ABANDON_PREPARED, ST_RESUMABLE_ABANDON,
    ST_AFTER_SEAL, ST_AFTER_ANCHOR,
})

TS_NONE = "NONE"
TS_ABANDONED = "ABANDONED"
TS_ANCHORED = "ANCHORED"
TERMINAL_STATES = frozenset({TS_NONE, TS_ABANDONED, TS_ANCHORED})

KIND_ABANDONED = "ABANDONED"
KIND_COMMITTED = "COMMITTED"
TERMINAL_KINDS = frozenset({KIND_ABANDONED, KIND_COMMITTED})

# ---------------------------------------------------------------------------
# 4. 退出码（固定；各分支不得自定）
# ---------------------------------------------------------------------------

EXIT_OK = 0            # 通过，或明确报告"尚无正式锚定"
EXIT_INTEGRITY = 1     # 仅 status：完整性失败（含 INCONSISTENT）
EXIT_USAGE = 2         # 参数或命令用法错误
EXIT_UNDETERMINED = 3  # 无法可靠判定：读不到、锁拿不到、平台不支持、IO 失败
EXIT_REFUSED = 4       # 判定完成且拒绝

# ---------------------------------------------------------------------------
# 5. 拒绝码
#
# REASONS 是白名单：Refused 只接受表中的码，防止拼写漂移逃过审查。
# REASON_EXIT 给出写入模式下的退出码；status 的退出码另按设计 §6 表推导，
# 不走这张表（status 的 INCONSISTENT 是 1，写入模式的 INCONSISTENT 是 4）。
# ---------------------------------------------------------------------------

REASONS = frozenset({
    # 平台与锁
    "REFUSED_PLATFORM_UNSUPPORTED",
    "REFUSED_LOCK_UNSAFE",
    "REFUSED_LOCK_SWAPPED",
    "REFUSED_CONCURRENT",
    "REFUSED_IO",
    "REFUSED_RANDOM_UNAVAILABLE",
    # 参数
    "REFUSED_PARAM_MISSING",
    "REFUSED_PARAM_FORMAT",
    "REFUSED_EXTERNAL_HASH_MISSING",
    "REFUSED_EXTERNAL_HASH_FORMAT",
    "REFUSED_TXN_ID_MISSING",
    # 状态
    "REFUSED_STATE_MISMATCH",
    "REFUSED_STATE_INCOMPLETE",
    "REFUSED_INCONSISTENT",
    # 事务记录
    "REFUSED_INTENT_MISSING",
    "REFUSED_INTENT_MALFORMED",
    "REFUSED_INTENT_AMBIGUOUS",
    "REFUSED_INTENT_MISMATCH",
    "REFUSED_TS_FORMAT",
    # 外部信任根与 SEAL
    "REFUSED_EXTERNAL_HASH_MISMATCH",
    "REFUSED_SEAL_UNTRUSTED",
    "REFUSED_SEAL_INTENT_DIVERGED",
    "REFUSED_MANIFEST_MISMATCH",
    "REFUSED_PATH_UNSAFE",
    # 归档
    "REFUSED_ARCHIVE_EXISTS",
    "REFUSED_ARCHIVE_UNSAFE",
    "REFUSED_ABANDON_FORBIDDEN",
    "REFUSED_WRITE_VERIFY_IO",
    "REFUSED_WRITE_VERIFY_MISMATCH",
    # 输入绑定与门槛
    "REFUSED_PREREG_MISSING",
    "REFUSED_PREREG_STATE",
    "REFUSED_PREREG_MISMATCH",
    "REFUSED_BINDING_BLOCK_MISSING",
    "REFUSED_BINDING_UNKNOWN_KEY",
    "REFUSED_BINDING_KEY_MISSING",
    "REFUSED_BINDING_MISMATCH",
    "REFUSED_MISSING_INPUT",
    "REFUSED_SEQ2_MISMATCH",
    "REFUSED_SEQ2_SEAL_MISMATCH",
    "REFUSED_SEQ2_MANIFEST_MISMATCH",
    "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED",
})

REASON_EXIT = {
    "REFUSED_PLATFORM_UNSUPPORTED": EXIT_UNDETERMINED,
    "REFUSED_LOCK_UNSAFE": EXIT_UNDETERMINED,
    "REFUSED_LOCK_SWAPPED": EXIT_UNDETERMINED,
    "REFUSED_CONCURRENT": EXIT_UNDETERMINED,
    "REFUSED_IO": EXIT_UNDETERMINED,
    "REFUSED_RANDOM_UNAVAILABLE": EXIT_UNDETERMINED,
    "REFUSED_PARAM_MISSING": EXIT_USAGE,
    "REFUSED_PARAM_FORMAT": EXIT_USAGE,
    "REFUSED_EXTERNAL_HASH_MISSING": EXIT_USAGE,
    "REFUSED_EXTERNAL_HASH_FORMAT": EXIT_USAGE,
    "REFUSED_TXN_ID_MISSING": EXIT_USAGE,
    "REFUSED_STATE_MISMATCH": EXIT_REFUSED,
    "REFUSED_STATE_INCOMPLETE": EXIT_REFUSED,
    "REFUSED_INCONSISTENT": EXIT_REFUSED,
    "REFUSED_INTENT_MISSING": EXIT_REFUSED,
    "REFUSED_INTENT_MALFORMED": EXIT_REFUSED,
    "REFUSED_INTENT_AMBIGUOUS": EXIT_REFUSED,
    "REFUSED_INTENT_MISMATCH": EXIT_REFUSED,
    "REFUSED_TS_FORMAT": EXIT_REFUSED,
    "REFUSED_EXTERNAL_HASH_MISMATCH": EXIT_REFUSED,
    "REFUSED_SEAL_UNTRUSTED": EXIT_REFUSED,
    "REFUSED_SEAL_INTENT_DIVERGED": EXIT_REFUSED,
    "REFUSED_MANIFEST_MISMATCH": EXIT_REFUSED,
    "REFUSED_PATH_UNSAFE": EXIT_REFUSED,
    "REFUSED_ARCHIVE_EXISTS": EXIT_REFUSED,
    "REFUSED_ARCHIVE_UNSAFE": EXIT_REFUSED,
    "REFUSED_ABANDON_FORBIDDEN": EXIT_REFUSED,
    "REFUSED_WRITE_VERIFY_IO": EXIT_UNDETERMINED,
    "REFUSED_WRITE_VERIFY_MISMATCH": EXIT_REFUSED,
    "REFUSED_PREREG_MISSING": EXIT_REFUSED,
    "REFUSED_PREREG_STATE": EXIT_REFUSED,
    "REFUSED_PREREG_MISMATCH": EXIT_REFUSED,
    "REFUSED_BINDING_BLOCK_MISSING": EXIT_REFUSED,
    "REFUSED_BINDING_UNKNOWN_KEY": EXIT_REFUSED,
    "REFUSED_BINDING_KEY_MISSING": EXIT_REFUSED,
    "REFUSED_BINDING_MISMATCH": EXIT_REFUSED,
    "REFUSED_MISSING_INPUT": EXIT_REFUSED,
    "REFUSED_SEQ2_MISMATCH": EXIT_REFUSED,
    "REFUSED_SEQ2_SEAL_MISMATCH": EXIT_REFUSED,
    "REFUSED_SEQ2_MANIFEST_MISMATCH": EXIT_REFUSED,
    "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED": EXIT_REFUSED,
}

# 两表必须严格一一对应。用显式 raise 而非 assert：python -O 会剥离 assert。
if REASONS != frozenset(REASON_EXIT):
    _missing_exit = sorted(REASONS - set(REASON_EXIT))
    _extra_exit = sorted(set(REASON_EXIT) - REASONS)
    raise RuntimeError("拒绝码表不一致：缺少退出码映射 %r；多余的映射 %r"
                       % (_missing_exit, _extra_exit))


class Refused(Exception):
    """判定结果：拒绝。reason 是拒绝码，exit_code 是进程退出码。"""

    def __init__(self, reason, detail):
        if reason not in REASONS:
            raise RuntimeError("未登记的拒绝码 %r（必须先加入 REASONS/REASON_EXIT）" % (reason,))
        self.reason = reason
        self.detail = detail
        self.exit_code = REASON_EXIT[reason]
        super().__init__("%s: %s" % (reason, detail))


def refuse(reason, detail):
    raise Refused(reason, detail)


# ---------------------------------------------------------------------------
# 6. 时间：秒级、固定 +00:00 后缀、不带小数秒（Rev-3 补充 1）
# ---------------------------------------------------------------------------

_TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
                    r"[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")
_TS_FMT = "%Y-%m-%dT%H:%M:%S+00:00"


def now_utc():
    return datetime.now(timezone.utc).strftime(_TS_FMT)


def parse_ts(value, what):
    """严格解析：整体匹配、格式不符一律拒绝，不做补救、不做时区换算。

    用 fullmatch 而不是带 $ 的 search：$ 允许匹配"末尾换行之前"的位置，
    会让 "2026-12-09T04:12:07+00:00\n" 通过。
    """
    if not isinstance(value, str) or _TS_RE.fullmatch(value) is None:
        refuse("REFUSED_TS_FORMAT",
               "%s=%r 不符合 YYYY-MM-DDTHH:MM:SS+00:00" % (what, value))
    try:
        return datetime.strptime(value, _TS_FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        refuse("REFUSED_TS_FORMAT", "%s=%r 不是合法时刻" % (what, value))


# ---------------------------------------------------------------------------
# 7. 哈希与序列化
# ---------------------------------------------------------------------------

_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def is_hex64(value):
    """严格：整体匹配，不接受末尾换行（fullmatch，不用 $）。"""
    return isinstance(value, str) and _HEX64_RE.fullmatch(value) is not None


def require_param_hex64(value, what):
    """命令行参数里的哈希：格式错属于用法错误（退出码 2）。"""
    if not is_hex64(value):
        refuse("REFUSED_PARAM_FORMAT", "%s=%r 不是 64 位小写十六进制" % (what, value))
    return value


def require_disk_hex64(value, what, reason="REFUSED_INTENT_MALFORMED"):
    """磁盘证据里的哈希：格式错是证据损坏（退出码 4），绝不能报成用法错误。

    reason 由调用方按字段来源指定（意图行 / SEAL / manifest / 归档 / 锚定行）。
    """
    if not is_hex64(value):
        refuse(reason, "%s=%r 不是 64 位小写十六进制（磁盘字段）" % (what, value))
    return value


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canon_bytes(obj):
    """规范化序列化：键排序、无空白、拒绝 NaN/Infinity。用于块哈希。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def canon_sha256(obj):
    return sha256_bytes(canon_bytes(obj))


def seal_bytes(obj):
    """SEAL 的字节形态：保留插入顺序、两空格缩进、末尾单个换行、拒绝 NaN。

    写入与"从意图重建"必须共用本函数，否则逐字节比对失去意义。
    """
    return (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False)
            + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# 8. JSON 读取：拒绝重复键与 NaN/Infinity
#
# json 模块默认让重复键"后者覆盖前者"，那会让同一行里藏两个 prereg_sha256
# 而解析结果只看最后一个。这里在解析层直接拒绝。
# 本函数只负责解析，抛 ValueError；拒绝码由调用方按来源映射。
# ---------------------------------------------------------------------------

def _reject_dup_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("重复键 %r" % (key,))
        seen[key] = value
    return seen


def _reject_constant(name):
    raise ValueError("不接受非标准 JSON 常量 %s" % (name,))


def strict_loads(raw, what):
    """解析 JSON 文本/字节。失败一律抛 ValueError，不返回半成品对象。"""
    try:
        return json.loads(raw, object_pairs_hook=_reject_dup_keys,
                          parse_constant=_reject_constant)
    except ValueError as exc:
        raise ValueError("%s 解析失败：%s" % (what, exc))


# ---------------------------------------------------------------------------
# 9. 目录链与目录 inode 锁（设计 L-A）
#
# 锁对象是 results 目录 fd 本身，不存在可被替换的锁文件。
# 所有路径解析都在 dirfd 上完成，不回到字符串路径重新解析。
# 能力不满足一律 REFUSED_PLATFORM_UNSUPPORTED（退出码 3），绝不降级。
#
# 信任边界（显式声明，防止被误读）：
#   * 工作根用 O_NOFOLLOW 打开，只禁止"最后一段"是符号链接；中间分量仍由
#     内核做路径解析。本工具不对工作根做身份认证，调用方须传入已确认的路径。
#   * RootChain.dev/ino 与 DirLock.dev/ino 只用于"是不是同一个 inode"的比对
#     与审计留痕，不是工作根或 results 的身份信任根。
# ---------------------------------------------------------------------------

_HAS_DIR_FLAGS = hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")
# 用 getattr 兜底：缺标志时模块仍能加载，由 probe_platform 统一拒绝，
# 而不是在 import 阶段抛 AttributeError（那等于绕过受控拒绝）。
_DIR_FLAGS = (os.O_RDONLY
              | getattr(os, "O_DIRECTORY", 0)
              | getattr(os, "O_NOFOLLOW", 0))


def _rel_parts(rel):
    """把相对路径拆成安全分量；绝对路径、空段、. 与 .. 一律拒绝。"""
    if not isinstance(rel, str) or not rel:
        refuse("REFUSED_PATH_UNSAFE", "路径为空或不是字符串")
    if rel.startswith("/"):
        refuse("REFUSED_PATH_UNSAFE", "不接受绝对路径：%r" % (rel,))
    if "\x00" in rel:
        refuse("REFUSED_PATH_UNSAFE", "路径含 NUL")
    parts = rel.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            refuse("REFUSED_PATH_UNSAFE", "路径含空段或 . / ..：%r" % (rel,))
    return parts


class RootChain:
    """工作根与每级子目录都用 O_NOFOLLOW|O_DIRECTORY 打开，逐级 dirfd 下钻。"""

    def __init__(self, root):
        if not _HAS_DIR_FLAGS:
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "缺少 O_DIRECTORY / O_NOFOLLOW")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            fd = os.open(root, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                refuse("REFUSED_PATH_UNSAFE", "工作根 %r 是符号链接或不是目录" % (root,))
            refuse("REFUSED_IO", "打不开工作根 %r：%s" % (root, exc))
        try:
            st = os.fstat(fd)
        except OSError as exc:
            os.close(fd)
            refuse("REFUSED_IO", "fstat 工作根失败：%s" % (exc,))
        self.fd = fd
        self.dev = st.st_dev
        self.ino = st.st_ino

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def open_dir(self, rel, create=False):
        """逐级打开目录，返回 fd。中间任一级是符号链接都会失败而非跟随。"""
        fd = os.dup(self.fd)
        try:
            for part in _rel_parts(rel):
                try:
                    nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(part, 0o755, dir_fd=fd)
                    nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = nfd
        except BaseException:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def stat_at(dir_fd, name):
        """不跟随符号链接的 stat；不存在返回 None。"""
        try:
            return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None


class DirLock:
    """results 目录 inode 上的 flock（L-A：无锁文件）。"""

    def __init__(self, chain, exclusive, label=RES_DIR):
        self.chain = chain
        self.exclusive = exclusive
        self.label = label
        self.fd = None
        self.dev = None
        self.ino = None

    # -- 内部清理 ---------------------------------------------------------

    def _release_quiet(self):
        """异常路径清理：尽力释放并关闭，返回问题列表，绝不抛出。"""
        fd = self.fd
        self.fd = None
        problems = []
        if fd is None:
            return problems
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError as exc:
            problems.append("unlock: %s" % (exc,))
        try:
            os.close(fd)
        except OSError as exc:
            problems.append("close: %s" % (exc,))
        return problems

    # -- 生命周期 ---------------------------------------------------------

    def acquire(self):
        if not _HAVE_FCNTL:
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "缺少 fcntl，无法建立互斥")
        try:
            fd = self.chain.open_dir(self.label)
        except OSError as exc:
            # ENOTDIR/ELOOP：results 是符号链接或不是目录，属路径问题而非 IO 问题
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                refuse("REFUSED_PATH_UNSAFE",
                       "%s 不是普通目录（符号链接或非目录）" % (self.label,))
            refuse("REFUSED_IO", "打不开 %s：%s" % (self.label, exc))

        mode = fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                refuse("REFUSED_CONCURRENT", "%s 已被另一进程持有%s锁"
                       % (self.label, "独占" if self.exclusive else "共享"))
            refuse("REFUSED_LOCK_UNSAFE", "flock 失败：%s" % (exc,))

        self.fd = fd
        try:
            st = os.fstat(fd)
            self.dev, self.ino = st.st_dev, st.st_ino
            self.verify()
        except BaseException:
            # acquire 未返回，调用方不会进入 with 体，__exit__ 不会执行；
            # 因此必须在此释放，且不得覆盖原始拒绝原因。
            problems = self._release_quiet()
            if problems:
                sys.stderr.write("WARNING acquire 失败后释放目录锁出错：%s（原始异常优先）\n"
                                 % "; ".join(problems))
            raise
        return self

    def verify(self):
        """复核路径仍指向本进程锁住的那个 inode。每次正式写入前必须再调。"""
        if self.fd is None:
            refuse("REFUSED_LOCK_UNSAFE", "锁未持有")
        st_held = os.fstat(self.fd)
        if (st_held.st_dev, st_held.st_ino) != (self.dev, self.ino):
            refuse("REFUSED_LOCK_SWAPPED",
                   "持锁 fd 的 inode 已变化（初始化 %s，当前 %d:%d）"
                   % (self.identity(), st_held.st_dev, st_held.st_ino))
        st_now = RootChain.stat_at(self.chain.fd, self.label)
        if st_now is None:
            refuse("REFUSED_LOCK_SWAPPED", "%s 在持锁期间消失或被改名" % (self.label,))
        if (st_now.st_dev, st_now.st_ino) != (self.dev, self.ino):
            refuse("REFUSED_LOCK_SWAPPED",
                   "%s 的目录项已指向另一个 inode（持有 %d:%d，路径 %d:%d）"
                   % (self.label, self.dev, self.ino, st_now.st_dev, st_now.st_ino))

    def identity(self):
        """目录 inode 身份，写进意图行作审计证据（不是身份信任根）。"""
        return (self.dev, self.ino)

    def release(self):
        """显式释放。无待抛异常时，释放失败必须报告，不得静默。"""
        problems = self._release_quiet()
        if problems:
            refuse("REFUSED_LOCK_UNSAFE", "释放目录锁失败：" + "; ".join(problems))

    def __enter__(self):
        return self.acquire()

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.release()
        else:
            # 已有原始异常：清理不得覆盖它，也不能假装释放成功——留一行明确告警
            problems = self._release_quiet()
            if problems:
                sys.stderr.write("WARNING 释放目录锁时出错：%s（原始异常优先）\n"
                                 % "; ".join(problems))
        return False


# -- 平台能力探测（真实系统调用，不触碰 results/） ---------------------------

LOCK_ACQUIRED = "LOCK_ACQUIRED"
LOCK_BLOCKED = "LOCK_BLOCKED"
PROBE_ERROR = "PROBE_ERROR"


def _child_try_lock(dfd, mode):
    """在子进程里尝试对同一目录加锁，返回三态之一。

    只把"子进程明确收到锁冲突"算作 LOCK_BLOCKED；打开失败、其他 errno、
    写管道失败、异常退出、未收到完整响应，一律 PROBE_ERROR。
    子进程退出状态必须为 0，否则也判 PROBE_ERROR——绝不允许把子进程崩溃
    读成"互斥成立"。
    """
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - 子进程
        try:
            os.close(r)
            try:
                fd = os.open(".", _DIR_FLAGS, dir_fd=dfd)
            except BaseException:
                os.write(w, b"E")
                os._exit(2)
            try:
                fcntl.flock(fd, mode | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                    os.write(w, b"0")
                    os._exit(0)
                os.write(w, b"E")
                os._exit(2)
            os.write(w, b"1")
            os._exit(0)
        except BaseException:
            try:
                os.write(w, b"E")
            except BaseException:
                pass
            os._exit(2)

    os.close(w)
    data = b""
    try:
        while len(data) < 1:
            chunk = os.read(r, 1)
            if not chunk:
                break
            data += chunk
    except OSError:
        data = b""
    finally:
        os.close(r)
    _, status = os.waitpid(pid, 0)

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        return PROBE_ERROR
    if data == b"1":
        return LOCK_ACQUIRED
    if data == b"0":
        return LOCK_BLOCKED
    return PROBE_ERROR


def _probe_nofollow(dfd):
    """O_NOFOLLOW 必须真的生效：符号链接不得被当作目录打开。

    三步都有，缺一即是假通过：先确认 link 确为符号链接，再确认带 _DIR_FLAGS
    的打开确实失败，且失败原因必须是"拒绝跟随链接"这一类 errno。
    """
    os.mkdir("real", 0o700, dir_fd=dfd)
    os.symlink("real", "link", dir_fd=dfd)

    st = os.stat("link", dir_fd=dfd, follow_symlinks=False)
    if not statmod.S_ISLNK(st.st_mode):
        refuse("REFUSED_PLATFORM_UNSUPPORTED",
               "O_NOFOLLOW 探测前提不成立：link 未被创建为符号链接")

    try:
        fd = os.open("link", _DIR_FLAGS, dir_fd=dfd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return
        refuse("REFUSED_PLATFORM_UNSUPPORTED",
               "O_NOFOLLOW 探测得到非预期 errno=%s(%s)，无法证明拒绝跟随"
               % (exc.errno, exc.strerror))
    os.close(fd)
    refuse("REFUSED_PLATFORM_UNSUPPORTED",
           "O_NOFOLLOW 未生效：符号链接被当作目录成功打开")


def _probe_fifo_nonblock(dfd):
    """O_NONBLOCK 必须存在且真能避开 FIFO 阻塞，否则日志打开路径不可信。

    验证三点：读端 O_NONBLOCK 打开 FIFO 立即返回且 fstat 识别为 FIFO；
    无读端时写端 O_NONBLOCK 立即 ENXIO；两者都不阻塞、不静默成功。
    """
    if not hasattr(os, "O_NONBLOCK"):
        refuse("REFUSED_PLATFORM_UNSUPPORTED",
               "缺少 O_NONBLOCK：无法在不阻塞的前提下打开日志文件")
    os.mkfifo("fifo", 0o600, dir_fd=dfd)
    try:
        try:
            fd = os.open("fifo", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=dfd)
        except OSError as exc:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "以 O_NONBLOCK 打开 FIFO 读端失败：%s" % (exc,))
        try:
            st = os.fstat(fd)
            if not statmod.S_ISFIFO(st.st_mode):
                refuse("REFUSED_PLATFORM_UNSUPPORTED",
                       "FIFO 打开后 fstat 未识别为 FIFO")
        finally:
            os.close(fd)

        try:
            wfd = os.open("fifo", os.O_WRONLY | os.O_NONBLOCK, dir_fd=dfd)
        except OSError as exc:
            if exc.errno != errno.ENXIO:
                refuse("REFUSED_PLATFORM_UNSUPPORTED",
                       "无读端时写端 O_NONBLOCK 返回 errno=%s(%s)，"
                       "预期 ENXIO" % (exc.errno, exc.strerror))
        else:
            os.close(wfd)
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "无读端时写端 O_NONBLOCK 仍打开成功：无法排除阻塞风险")
    finally:
        os.unlink("fifo", dir_fd=dfd)


def _probe_mutex(dfd):
    """跨进程互斥：EX 冲突、SH 与 EX 冲突、释放后可得。

    每一个结果都区分"锁冲突"与"探测出错"：探测出错按平台能力不足拒绝，
    绝不当作互斥成立。
    """
    fd = os.open(".", _DIR_FLAGS, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not statmod.S_ISDIR(st.st_mode):
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "O_DIRECTORY 打开的不是目录")

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        res = _child_try_lock(dfd, fcntl.LOCK_EX)
        if res == PROBE_ERROR:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "子进程探测异常：父进程持 EX 时的 EX 冲突测试未能完成")
        if res == LOCK_ACQUIRED:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "目录 flock 不互斥：父进程持 EX 时子进程仍取得 EX")

        res = _child_try_lock(dfd, fcntl.LOCK_SH)
        if res == PROBE_ERROR:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "子进程探测异常：父进程持 EX 时的 SH 冲突测试未能完成")
        if res == LOCK_ACQUIRED:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "目录 flock 不互斥：父进程持 EX 时子进程仍取得 SH")

        fcntl.flock(fd, fcntl.LOCK_UN)

        res = _child_try_lock(dfd, fcntl.LOCK_EX)
        if res == PROBE_ERROR:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "子进程探测异常：释放后的再获取测试未能完成")
        if res == LOCK_BLOCKED:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "目录 flock 释放后子进程仍无法取得 EX")

        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)

        res = _child_try_lock(dfd, fcntl.LOCK_EX)
        if res == PROBE_ERROR:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "子进程探测异常：父进程持 SH 时的 EX 冲突测试未能完成")
        if res == LOCK_ACQUIRED:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "目录 flock 不互斥：父进程持 SH 时子进程取得 EX")

        # 反向：共享锁之间必须相容，否则两个并发 status 会被互相拒绝。
        res = _child_try_lock(dfd, fcntl.LOCK_SH)
        if res == PROBE_ERROR:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "子进程探测异常：父进程持 SH 时的 SH 相容测试未能完成")
        if res != LOCK_ACQUIRED:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "目录 flock 共享锁不相容：父进程持 SH 时子进程仍无法取得 SH")

        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _probe_publish(dfd):
    """link 的 no-replace 语义 + 文件/目录 fsync。"""
    os.mkdir("pub", 0o700, dir_fd=dfd)
    pfd = os.open("pub", _DIR_FLAGS, dir_fd=dfd)
    try:
        fd = os.open("t", os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600, dir_fd=pfd)
        try:
            os.write(fd, b"probe")
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link("t", "f", src_dir_fd=pfd, dst_dir_fd=pfd, follow_symlinks=False)
        except TypeError as exc:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "os.link 不支持所需参数形式（no-replace 发布依赖）：%s" % (exc,))
        try:
            os.link("t", "f", src_dir_fd=pfd, dst_dir_fd=pfd, follow_symlinks=False)
        except FileExistsError:
            pass
        else:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "link 不具备 no-replace 语义：目标已存在却仍然成功")
        os.unlink("f", dir_fd=pfd)
        os.fsync(pfd)
    finally:
        os.close(pfd)


def _probe_replace(dfd, need_write):
    """真实覆盖替换：临时名 → 已存在的正式名。

    manifest / SEAL 的实际写入路径就是"写临时文件，再 replace 到正式名"，
    因此探测必须使用**已存在的目标**，并验证：目标存在、是普通文件、
    内容为新内容、源文件已消失。
    """
    if not need_write:
        return
    os.mkdir("rpl", 0o700, dir_fd=dfd)
    pfd = os.open("rpl", _DIR_FLAGS, dir_fd=dfd)
    try:
        for name, payload in (("tmp", b"new"), ("dst", b"old")):
            f = os.open(name, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600, dir_fd=pfd)
            try:
                os.write(f, payload)
                os.fsync(f)
            finally:
                os.close(f)

        try:
            os.replace("tmp", "dst", src_dir_fd=pfd, dst_dir_fd=pfd)
        except TypeError as exc:
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "os.replace 不支持 dir_fd（manifest/SEAL 原子替换依赖）：%s" % (exc,))

        st = RootChain.stat_at(pfd, "dst")
        if st is None:
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "replace 后目标不存在")
        if not statmod.S_ISREG(st.st_mode):
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "replace 后目标不是普通文件")
        if RootChain.stat_at(pfd, "tmp") is not None:
            refuse("REFUSED_PLATFORM_UNSUPPORTED", "replace 后源文件仍然存在")

        f = os.open("dst", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
        try:
            got = os.read(f, 32)
        finally:
            os.close(f)
        if got != b"new":
            refuse("REFUSED_PLATFORM_UNSUPPORTED",
                   "replace 后目标内容不符：得到 %r" % (got,))

        os.unlink("dst", dir_fd=pfd)
        os.fsync(pfd)
    finally:
        os.close(pfd)


def probe_platform(need_write):
    """真实系统调用探测。不看 os.supports_dir_fd：它漏登记 os.replace，会误报。

    探测只在系统临时目录内进行，不触碰 results/。
    缺 fcntl 或缺目录标志时立即拒绝，不做无意义的后续探测。
    """
    if not _HAVE_FCNTL:
        refuse("REFUSED_PLATFORM_UNSUPPORTED", "缺少 fcntl：无法建立目录互斥")
    if not _HAS_DIR_FLAGS:
        refuse("REFUSED_PLATFORM_UNSUPPORTED", "缺少 O_DIRECTORY / O_NOFOLLOW")

    tmp = None
    try:
        tmp = tempfile.mkdtemp(prefix="s5fz33_probe_")
        dfd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _probe_nofollow(dfd)
            _probe_fifo_nonblock(dfd)
            _probe_mutex(dfd)
            if need_write:
                _probe_publish(dfd)
                _probe_replace(dfd, need_write)
        finally:
            os.close(dfd)
    except Refused:
        raise
    except (OSError, AttributeError, TypeError) as exc:
        refuse("REFUSED_PLATFORM_UNSUPPORTED",
               "平台探测异常 %s: %s" % (type(exc).__name__, exc))
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# 10. 事务日志（append-only JSONL）与原子写入
#
# 意图记录只解决事务连续性：它能证明"磁盘状态与中断前记录的事务意图一致"，
# 不能证明自己没有被事后改写。信任根永远是外部 --expect-seal-sha256。
# 日志只追加：不截断、不修复、不改写。残缺行、重复行、互斥归属一律拒绝。
# 记录一律单行、键排序、无空白、拒绝 NaN，与 canon_bytes 同源。
# 本段只做读写与自洽性，事务语义判定留给第 12 段。
#
# 并发前置条件：本段所有写函数（append_*、publish_atomic）都不自带互斥，
# 调用方必须已持有 results 目录的独占 DirLock，并在读与写之间不做其他动作。
# 函数内部会复核锁仍有效，但"先读、再追加"的原子性由该锁提供。
#
# FIFO 风险：O_RDONLY 打开 FIFO 会阻塞到有写端出现，fstat 检查来不及生效。
# 因此所有打开都带 O_NONBLOCK，打开后立即 fstat 并要求普通文件。
# 平台不支持 O_NONBLOCK 时由 probe_platform 拒绝，绝不在阻塞风险下继续。
# ---------------------------------------------------------------------------

INTENT_SCHEMA = "pqb-s5-intent/v2"
# v2 起终态记录自带归档绑定：manifest_sha256 + archived_manifest_rel。
# 没有这两个字段，终态只能核对 txn_id / sequence / prev_state，无法证明它确认的
# 归档 manifest 就是 _prepared.json 声称的那一份。v1 终态不做静默兼容。
TERMINAL_SCHEMA = "pqb-s5-terminal/v2"

# 候选 SEAL 绑定（v1）。freeze 在 SEAL 生成之前写意图，意图里的
# candidate_seal_sha256 必然为空；而 COMMITTED 终态要求记录一个独立的候选值。
# 这条绑定记录就是那个来源：freeze 之后、commit 之前，把"已通过独立渠道确认
# 的候选 SEAL 哈希"绑定到事务上。写入时当场核对磁盘 SEAL，commit 时再核对
# 一次——两次之间存在替换，就能被发现。一事务最多一条，只追加。
BINDING_SCHEMA = "pqb-s5-seal-binding/v1"
BINDING_KEYS = frozenset({"schema", "sequence", "txn_id",
                          "candidate_seal_sha256", "bound_at_utc"})

# 事务身份含 128 bit 随机 nonce（v2 起）。理由：txn_id 必须可被独立复算，而它
# 由记录内容决定，内容里只有秒级时间戳；同一秒、同参数在同一目录重复执行会产生
# 相同 txn_id，日志唯一性约束会把一次合法的新事务挡在门外。nonce 写入意图、
# 成为不可变事务证据，只参与身份计算，不是实验参数，不影响任何统计结论。
# 随机源失败时拒绝创建事务，不用时间戳/PID 降级替代。
NONCE_BYTES = 16
_NONCE_RE = re.compile(r"[0-9a-f]{32}")

INTENT_NAME = INTENT_REL.rsplit("/", 1)[-1]
TERMINAL_NAME = TERMINAL_REL.rsplit("/", 1)[-1]
BINDING_NAME = BINDING_REL.rsplit("/", 1)[-1]

# commit 不追加意图行：它已经有同 txn_id 的意图，再追加一条同 ID 记录会
# 触发"同一 txn_id 多条意图"的冲突判定。commit 的落点只有处理日志。
# abandon 同理不新建事务身份：它是已有 freeze 事务的终结操作，沿用原 txn_id，
# 事实由归档产物与终态记录表达。若将来要支持 op="abandon"，必须先给出
# "如何引用并终结原 freeze 事务"的独立事务模型，不能只为保留枚举值造第二身份。
INTENT_OPS = frozenset({"freeze"})

_HAS_NONBLOCK = hasattr(os, "O_NONBLOCK")
_RD_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
_APPEND_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                 | getattr(os, "O_NONBLOCK", 0))

INTENT_HASH_KEYS = ("prereg_sha256", "tool_sha256",
                    "seq2_seal_sha256", "lifecycle_evidence_sha256")

INTENT_KEYS = frozenset({
    "schema", "sequence", "op", "txn_id", "nonce", "prev_state",
    "written_at_utc", "frozen_at_utc", "candidate_seal_sha256",
    "manifest_sha256", "prereg_sha256", "tool_sha256",
    "seq2_seal_sha256", "lifecycle_evidence_sha256",
})

TERMINAL_KEYS = frozenset({
    "schema", "sequence", "txn_id", "kind", "prev_state", "written_at_utc",
    "candidate_seal_sha256", "sealed_sha256", "anchor_sha256",
    "manifest_sha256", "archived_manifest_rel",
})

PREPARED_KEYS = frozenset({
    "schema", "sequence", "txn_id", "prev_state", "written_at_utc",
    "manifest_sha256", "archived_manifest_rel",
})


def _require_keys(obj, keys, what, reason="REFUSED_INTENT_MALFORMED"):
    """字段白名单：必须完全一致，多一个或少一个都拒绝。"""
    if not isinstance(obj, dict):
        refuse(reason, "%s 不是 JSON 对象" % (what,))
    got = set(obj)
    if got == keys:
        return
    missing = sorted(keys - got)
    extra = sorted(got - keys)
    refuse(reason, "%s 字段集合不符：缺少 %r；多出 %r" % (what, missing, extra))


def _require_str(rec, key, where, reason="REFUSED_INTENT_MALFORMED"):
    """集合成员判断之前必须先确认是字符串，否则 list/dict 会抛 TypeError 逃逸。"""
    value = rec[key]
    if not isinstance(value, str):
        refuse(reason, "%s.%s 不是字符串（实际 %s）"
               % (where, key, type(value).__name__))
    return value


def _require_int(rec, key, where, reason="REFUSED_INTENT_MALFORMED"):
    value = rec[key]
    if not isinstance(value, int) or isinstance(value, bool):
        refuse(reason, "%s.%s 不是整数（实际 %s）"
               % (where, key, type(value).__name__))
    return value


def _fsync_dir(fd, what="results 目录"):
    try:
        os.fsync(fd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "%s fsync 失败：%s" % (what, exc))


def read_whole_file(dfd, name, what=None):
    """只读、不跟随符号链接、必须是普通文件；不存在返回 None。"""
    label = what or name
    try:
        fd = os.open(name, _RD_FLAGS, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            refuse("REFUSED_PATH_UNSAFE", "%s 是符号链接或非普通文件" % (label,))
        refuse("REFUSED_IO", "打不开 %s：%s" % (label, exc))
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode):
            refuse("REFUSED_PATH_UNSAFE", "%s 不是普通文件" % (label,))
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        refuse("REFUSED_IO", "读取 %s 失败：%s" % (label, exc))
    finally:
        os.close(fd)


def _write_new_file(dfd, name, data):
    """O_EXCL 新建并 fsync；已存在即拒绝，绝不覆盖。

    失败时不删除已经写出的残留：崩溃安全设计要求不擅自清理不确定状态。
    残留如何归类由第 12 段判定，本段不为了"看起来干净"而自动清理。
    """
    try:
        fd = os.open(name,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dfd)
    except FileExistsError:
        refuse("REFUSED_STATE_MISMATCH", "临时文件 %s 已存在，拒绝覆盖" % (name,))
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "新建 %s 失败：%s" % (name, exc))
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                refuse("REFUSED_WRITE_VERIFY_IO", "写入 %s 出现短写" % (name,))
            view = view[written:]
        os.fsync(fd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "写入 %s 失败：%s" % (name, exc))
    finally:
        os.close(fd)


def _append_line(dfd, name, payload):
    """O_APPEND 追加一行并 fsync；只增不改。"""
    try:
        fd = os.open(name, _APPEND_FLAGS, 0o600, dir_fd=dfd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "打开日志 %s 失败：%s" % (name, exc))
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode):
            refuse("REFUSED_PATH_UNSAFE", "日志 %s 不是普通文件" % (name,))
        if st.st_nlink != 1:
            refuse("REFUSED_PATH_UNSAFE",
                   "日志 %s 有 %d 个硬链接，追加会写穿到目录外"
                   % (name, st.st_nlink))
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                refuse("REFUSED_WRITE_VERIFY_IO", "追加 %s 出现短写" % (name,))
            view = view[written:]
        os.fsync(fd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "追加 %s 失败：%s" % (name, exc))
    finally:
        os.close(fd)
    _fsync_dir(dfd)


def _publish_link(dfd, tmp_name, final_name):
    """用 link 的 no-replace 语义发布；目标已存在即拒绝，绝不用 replace。"""
    try:
        os.link(tmp_name, final_name, src_dir_fd=dfd, dst_dir_fd=dfd,
                follow_symlinks=False)
    except FileExistsError:
        refuse("REFUSED_STATE_MISMATCH",
               "%s 已存在，拒绝覆盖（no-replace 发布）" % (final_name,))
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "发布 %s 失败：%s" % (final_name, exc))


def publish_atomic(dfd, tmp_name, final_name, data, lock):
    """新建 → link 发布 → 读回校验 → 删临时名 → 目录 fsync。

    发布同样是正式写入，必须与持锁目录绑定，不能只凭"某个锁有效"。
    """
    _require_exclusive_lock(lock, dfd, "发布 %s" % (final_name,))
    expect = sha256_bytes(data)
    _write_new_file(dfd, tmp_name, data)
    _publish_link(dfd, tmp_name, final_name)
    back = read_whole_file(dfd, final_name)
    if back is None:
        refuse("REFUSED_WRITE_VERIFY_IO", "发布后读不到 %s" % (final_name,))
    actual = sha256_bytes(back)
    if actual != expect:
        refuse("REFUSED_WRITE_VERIFY_MISMATCH",
               "%s 读回哈希不符：期望 %s，实际 %s" % (final_name, expect, actual))
    try:
        os.unlink(tmp_name, dir_fd=dfd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "删除临时名 %s 失败：%s" % (tmp_name, exc))
    _fsync_dir(dfd)


def parse_jsonl(raw, what):
    """逐行严格解析。末行缺换行、空行、非对象，一律拒绝，不截断不修复。"""
    if not raw:
        return []
    if not raw.endswith(b"\n"):
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 末行没有换行符，可能是残缺行；拒绝自动修复" % (what,))
    out = []
    for index, line in enumerate(raw.split(b"\n")[:-1], 1):
        if not line.strip():
            refuse("REFUSED_INTENT_MALFORMED", "%s 第 %d 行为空行" % (what, index))
        try:
            obj = strict_loads(line, "%s 第 %d 行" % (what, index))
        except ValueError as exc:
            refuse("REFUSED_INTENT_MALFORMED", str(exc))
        if not isinstance(obj, dict):
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 第 %d 行不是 JSON 对象" % (what, index))
        # 规范编码：必须与 canon_bytes 逐字节一致（键排序、无空白、无 NaN）。
        # 否则带空格、键序不同但语义等价的写法会被接受，格式约束形同虚设。
        if canon_bytes(obj) != line:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 第 %d 行不是规范编码（须键排序、无多余空白、"
                   "与 canon_bytes 同源）" % (what, index))
        out.append(obj)
    return out


def _intent_identity(rec):
    """txn_id = 除 txn_id 外全部字段（含 nonce）的规范化哈希。

    可复算，用于冲突检测，不是信任根。nonce 让同一秒、同参数的两个事务得到
    不同身份：128 bit 随机值的碰撞概率不是本工具需要容忍的量级。
    """
    body = {k: v for k, v in rec.items() if k != "txn_id"}
    return canon_sha256(body)


def _new_nonce():
    """128 bit 随机 nonce。失败即拒绝，绝不退回时间戳/PID。"""
    try:
        raw = secrets.token_bytes(NONCE_BYTES)
    except Exception as exc:  # 随机源不可用属于"无法可靠判定"，必须停下
        refuse("REFUSED_RANDOM_UNAVAILABLE",
               "无法取得 %d 字节随机 nonce：%s；拒绝以时间戳或 PID 降级替代"
               % (NONCE_BYTES, exc))
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != NONCE_BYTES:
        refuse("REFUSED_RANDOM_UNAVAILABLE",
               "随机源返回的长度不是 %d 字节，无法作为 nonce" % (NONCE_BYTES,))
    return raw.hex()


def build_intent(op, prev_state, frozen_at, candidate_seal_sha256,
                 manifest_sha256, hashes):
    """构造一条意图记录。

    manifest_sha256 可为 None：freeze 的意图写在 manifest 之前，此时还没有
    manifest。何时必须非空由第 12 段按 prev_state 判定，本段不做语义推断。
    """
    if not isinstance(op, str) or op not in INTENT_OPS:
        refuse("REFUSED_PARAM_FORMAT", "未知意图操作 %r" % (op,))
    if not isinstance(prev_state, str) or prev_state not in INTENT_PREV_STATES:
        refuse("REFUSED_STATE_MISMATCH",
               "意图前置状态 %r 不在允许集合 %r 内"
               % (prev_state, sorted(INTENT_PREV_STATES)))
    if not isinstance(hashes, dict) or set(hashes) != set(INTENT_HASH_KEYS):
        refuse("REFUSED_INTENT_MALFORMED",
               "意图哈希块字段集合不符：期望 %r，实际 %r"
               % (sorted(INTENT_HASH_KEYS), sorted(hashes if isinstance(hashes, dict) else ())))
    rec = {
        "schema": INTENT_SCHEMA,
        "sequence": SEQUENCE_REQUIRED,
        "op": op,
        "txn_id": "",
        "nonce": _new_nonce(),
        "prev_state": prev_state,
        "written_at_utc": now_utc(),
        "frozen_at_utc": frozen_at,
        "candidate_seal_sha256": candidate_seal_sha256,
        "manifest_sha256": manifest_sha256,
        "prereg_sha256": hashes["prereg_sha256"],
        "tool_sha256": hashes["tool_sha256"],
        "seq2_seal_sha256": hashes["seq2_seal_sha256"],
        "lifecycle_evidence_sha256": hashes["lifecycle_evidence_sha256"],
    }
    rec["txn_id"] = _intent_identity(rec)
    return rec


def check_intent_record(rec, where):
    _require_keys(rec, INTENT_KEYS, where)
    for key in ("schema", "op", "prev_state", "txn_id", "nonce",
                "written_at_utc", "frozen_at_utc"):
        _require_str(rec, key, where)
    _require_int(rec, "sequence", where)
    if rec["schema"] != INTENT_SCHEMA:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 schema=%r，本工具只接受 %r"
               % (where, rec["schema"], INTENT_SCHEMA))
    if rec["sequence"] != SEQUENCE_REQUIRED:
        refuse("REFUSED_STATE_MISMATCH",
               "%s 的 sequence=%r，本工具只处理序列 %d"
               % (where, rec["sequence"], SEQUENCE_REQUIRED))
    if rec["op"] not in INTENT_OPS:
        refuse("REFUSED_INTENT_MALFORMED", "%s 的 op=%r 未登记" % (where, rec["op"]))
    if rec["prev_state"] not in INTENT_PREV_STATES:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 prev_state=%r 不在意图前置状态集合 %r 内"
               % (where, rec["prev_state"], sorted(INTENT_PREV_STATES)))
    require_disk_hex64(rec["txn_id"], "%s.txn_id" % (where,))
    if _NONCE_RE.fullmatch(rec["nonce"]) is None:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s.nonce=%r 不是 32 位小写十六进制（128 bit）" % (where, rec["nonce"]))
    parse_ts(rec["written_at_utc"], "%s.written_at_utc" % (where,))
    parse_ts(rec["frozen_at_utc"], "%s.frozen_at_utc" % (where,))
    if rec["candidate_seal_sha256"] is not None:
        require_disk_hex64(rec["candidate_seal_sha256"],
                           "%s.candidate_seal_sha256" % (where,))
    if rec["manifest_sha256"] is not None:
        require_disk_hex64(rec["manifest_sha256"], "%s.manifest_sha256" % (where,))
    for key in INTENT_HASH_KEYS:
        require_disk_hex64(rec[key], "%s.%s" % (where, key))
    if _intent_identity(rec) != rec["txn_id"]:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 txn_id 与其余字段复算不符（记录被改写或拼接错误）" % (where,))


def build_terminal(kind, txn_id, prev_state, candidate_seal_sha256,
                   sealed_sha256, anchor_sha256, manifest_sha256,
                   archived_manifest_rel):
    """构造终态记录。字段组合按 kind / prev_state 固定，不接受自由组合。

    调用方只能传已验证的事务事实：ABANDONED 的 manifest 字段来自实际移入归档
    的字节哈希；COMMITTED 的来自已与磁盘逐字节一致的 manifest。
    """
    if not isinstance(kind, str) or kind not in TERMINAL_KINDS:
        refuse("REFUSED_PARAM_FORMAT", "未知终态类型 %r" % (kind,))
    if kind == KIND_COMMITTED:
        if prev_state != ST_AFTER_SEAL:
            refuse("REFUSED_STATE_MISMATCH",
                   "COMMITTED 终态只能来自 %s，实测 %r" % (ST_AFTER_SEAL, prev_state))
        require_disk_hex64(manifest_sha256, "终态.manifest_sha256")
        if archived_manifest_rel is not None:
            refuse("REFUSED_STATE_MISMATCH",
                   "COMMITTED 终态不接受 archived_manifest_rel（manifest 未归档）")
        # candidate 与 sealed 语义不同：前者是提交前已被外部确认的候选值，
        # 后者是落盘字节的哈希。构造器要求两者都给出，不允许把同一来源
        # 灌进两个字段——那会让终态失去独立核对候选与落盘值的能力。
        require_disk_hex64(candidate_seal_sha256, "终态.candidate_seal_sha256")
        require_disk_hex64(sealed_sha256, "终态.sealed_sha256")
        require_disk_hex64(anchor_sha256, "终态.anchor_sha256")
        # 两个字段来源不同（绑定记录 / 磁盘字节），但独立计算之后必须相等。
        # 不相等说明提交时看到的东西与绑定时确认的不是同一个。
        if candidate_seal_sha256 != sealed_sha256:
            refuse("REFUSED_STATE_MISMATCH",
                   "COMMITTED 终态的 candidate_seal_sha256 与 sealed_sha256 必须相等"
                   "（候选 %s / 落盘 %s）"
                   % (candidate_seal_sha256[:12], sealed_sha256[:12]))
    else:
        if prev_state not in ABANDONABLE_PREV_STATES:
            refuse("REFUSED_STATE_MISMATCH",
                   "ABANDONED 终态的前态必须在 %s 内，实测 %r"
                   % (sorted(ABANDONABLE_PREV_STATES), prev_state))
        if prev_state == ST_INTENT_ONLY:
            if manifest_sha256 is not None or archived_manifest_rel is not None:
                refuse("REFUSED_STATE_MISMATCH",
                       "INTENT_ONLY 放弃没有 manifest，终态不得带 manifest 字段")
        else:
            require_disk_hex64(manifest_sha256, "终态.manifest_sha256")
            if archived_manifest_rel != ARCHIVED_MANIFEST_NAME:
                refuse("REFUSED_STATE_MISMATCH",
                       "AFTER_MANIFEST 放弃必须记录 archived_manifest_rel=%r，实测 %r"
                       % (ARCHIVED_MANIFEST_NAME, archived_manifest_rel))
        # 放弃路径上没有 SEAL 可言：候选、落盘、锚定三个哈希都必须为空，
        # 带任何一个都说明终态与"从未封存"这一事实矛盾。
        if candidate_seal_sha256 is not None:
            refuse("REFUSED_STATE_MISMATCH",
                   "ABANDONED 终态不得带 candidate_seal_sha256")
        if sealed_sha256 is not None or anchor_sha256 is not None:
            refuse("REFUSED_STATE_MISMATCH",
                   "ABANDONED 终态不得带 sealed/anchor 哈希")
    require_disk_hex64(txn_id, "终态.txn_id")
    return {
        "schema": TERMINAL_SCHEMA,
        "sequence": SEQUENCE_REQUIRED,
        "txn_id": txn_id,
        "kind": kind,
        "prev_state": prev_state,
        "written_at_utc": now_utc(),
        "candidate_seal_sha256": candidate_seal_sha256,
        "sealed_sha256": sealed_sha256,
        "anchor_sha256": anchor_sha256,
        "manifest_sha256": manifest_sha256,
        "archived_manifest_rel": archived_manifest_rel,
    }


def check_terminal_record(rec, where):
    _require_keys(rec, TERMINAL_KEYS, where)
    for key in ("schema", "kind", "prev_state", "txn_id", "written_at_utc"):
        _require_str(rec, key, where)
    _require_int(rec, "sequence", where)
    if rec["schema"] != TERMINAL_SCHEMA:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 schema=%r，本工具只接受 %r"
               % (where, rec["schema"], TERMINAL_SCHEMA))
    if rec["sequence"] != SEQUENCE_REQUIRED:
        refuse("REFUSED_STATE_MISMATCH",
               "%s 的 sequence=%r，本工具只处理序列 %d"
               % (where, rec["sequence"], SEQUENCE_REQUIRED))
    if rec["kind"] not in TERMINAL_KINDS:
        refuse("REFUSED_INTENT_MALFORMED", "%s 的 kind=%r 未登记" % (where, rec["kind"]))
    # prev_state 与 manifest 字段按终态类型分别收紧，不用 ACTIVE_STATES 兜底：
    #   COMMITTED 只能来自 AFTER_SEAL，带最终 manifest 哈希、不带归档路径；
    #   ABANDONED 只能来自 INTENT_ONLY / AFTER_MANIFEST，字段组合由前态固定：
    #     INTENT_ONLY    -> manifest_sha256=null, archived_manifest_rel=null
    #     AFTER_MANIFEST -> manifest_sha256=被归档字节哈希, archived=manifest.sha256
    # 两个前态都必须是"原事务状态"，不能写成 abandon 自己的中间进度。
    if rec["kind"] == KIND_COMMITTED:
        if rec["prev_state"] != ST_AFTER_SEAL:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 是 COMMITTED，prev_state 必须是 %s，实测 %r"
                   % (where, ST_AFTER_SEAL, rec["prev_state"]))
        require_disk_hex64(rec["manifest_sha256"], "%s.manifest_sha256" % (where,))
        if rec["archived_manifest_rel"] is not None:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 是 COMMITTED，manifest 未归档，archived_manifest_rel 必须为 null"
                   % (where,))
    else:
        if rec["prev_state"] not in ABANDONABLE_PREV_STATES:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 是 ABANDONED，prev_state 必须在 %s 内，实测 %r"
                   % (where, sorted(ABANDONABLE_PREV_STATES), rec["prev_state"]))
        if rec["prev_state"] == ST_INTENT_ONLY:
            if rec["manifest_sha256"] is not None \
                    or rec["archived_manifest_rel"] is not None:
                refuse("REFUSED_INTENT_MALFORMED",
                       "%s 由 INTENT_ONLY 放弃，manifest 字段必须均为 null" % (where,))
        else:
            require_disk_hex64(rec["manifest_sha256"], "%s.manifest_sha256" % (where,))
            if rec["archived_manifest_rel"] != ARCHIVED_MANIFEST_NAME:
                refuse("REFUSED_INTENT_MALFORMED",
                       "%s 由 AFTER_MANIFEST 放弃，archived_manifest_rel 必须是 %r，实测 %r"
                       % (where, ARCHIVED_MANIFEST_NAME, rec["archived_manifest_rel"]))
    require_disk_hex64(rec["txn_id"], "%s.txn_id" % (where,))
    parse_ts(rec["written_at_utc"], "%s.written_at_utc" % (where,))
    if rec["kind"] == KIND_COMMITTED:
        # 三个哈希缺一不可：候选（提交前外部确认值）、落盘（实际文件字节）、
        # 锚定行。只校验 sealed 会让"候选与落盘分叉"无从发现。
        require_disk_hex64(rec["candidate_seal_sha256"],
                           "%s.candidate_seal_sha256" % (where,))
        require_disk_hex64(rec["sealed_sha256"], "%s.sealed_sha256" % (where,))
        require_disk_hex64(rec["anchor_sha256"], "%s.anchor_sha256" % (where,))
        if rec["candidate_seal_sha256"] != rec["sealed_sha256"]:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 的 candidate_seal_sha256 与 sealed_sha256 不相等："
                   "候选值与落盘值必须是同一个 SEAL" % (where,))
    else:
        if rec["candidate_seal_sha256"] is not None:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 是 ABANDONED，却带有 candidate_seal_sha256" % (where,))
        if rec["sealed_sha256"] is not None or rec["anchor_sha256"] is not None:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 是 ABANDONED，却带有 sealed/anchor 哈希" % (where,))


def _check_monotonic(records, what, key="written_at_utc"):
    """同一日志内时间字段必须单调不递减。

    按实际记录顺序比较，不排序后再比——排序会把"顺序被破坏"这件事抹掉。
    """
    previous = None
    for index, rec in enumerate(records, 1):
        current = parse_ts(rec[key], "%s第 %d 行 %s" % (what, index, key))
        if previous is not None and current < previous:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s第 %d 行时间戳早于前一行，日志顺序被破坏" % (what, index))
        previous = current


def _require_time_forward(previous, rec, key, what, reason):
    """追加前的时间单调性：待写记录不得早于该日志末条。

    读侧校验无法替代这一步：倒序记录一旦落盘，整份日志在下次读取时就会
    被拒绝，而锚定行之类的前序写入已经发生，只能人工处置。因此必须在
    _append_line() 之前判定。
    """
    if not previous:
        return
    last = parse_ts(previous[-1][key], "%s末条 %s" % (what, key))
    current = parse_ts(rec[key], "待追加%s %s" % (what, key))
    if current < last:
        refuse(reason,
               "待追加%s的 %s=%s 早于日志末条 %s：拒绝写入倒序记录"
               % (what, key, rec[key], previous[-1][key]))


def check_intent_log(records):
    """日志级自洽：一事务一意图；同一候选 SEAL 只属于一个事务；时间单调。"""
    by_txn = {}
    seal_owner = {}
    for index, rec in enumerate(records, 1):
        where = "意图日志第 %d 行" % index
        check_intent_record(rec, where)
        txn = rec["txn_id"]
        if txn in by_txn:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "同一 txn_id 出现多条意图记录：%s（%s）" % (txn, where))
        by_txn[txn] = rec
        seal = rec["candidate_seal_sha256"]
        if seal is not None:
            if seal in seal_owner and seal_owner[seal] != txn:
                refuse("REFUSED_INTENT_AMBIGUOUS",
                       "同一候选 SEAL %s 归属多个 txn_id：%s / %s"
                       % (seal, seal_owner[seal], txn))
            seal_owner[seal] = txn
    _check_monotonic(records, "意图日志")
    return by_txn


def check_terminal_log(records):
    """终态日志自洽：一个事务只能有一条终态记录；时间单调。"""
    by_txn = {}
    for index, rec in enumerate(records, 1):
        where = "处理日志第 %d 行" % index
        check_terminal_record(rec, where)
        txn = rec["txn_id"]
        if txn in by_txn:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "同一 txn_id 出现多条终态记录：%s（%s）" % (txn, where))
        by_txn[txn] = rec
    _check_monotonic(records, "处理日志")
    return by_txn


def check_binding_record(rec, where):
    """候选绑定记录：字段集合固定，txn_id 与候选哈希都是 64 位小写十六进制。"""
    _require_keys(rec, BINDING_KEYS, where)
    for key in ("schema", "txn_id", "bound_at_utc"):
        _require_str(rec, key, where)
    _require_int(rec, "sequence", where)
    if rec["schema"] != BINDING_SCHEMA:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 schema=%r，本工具只接受 %r"
               % (where, rec["schema"], BINDING_SCHEMA))
    if rec["sequence"] != SEQUENCE_REQUIRED:
        refuse("REFUSED_STATE_MISMATCH",
               "%s 的 sequence=%r，本工具只处理序列 %d"
               % (where, rec["sequence"], SEQUENCE_REQUIRED))
    require_disk_hex64(rec["txn_id"], "%s.txn_id" % (where,))
    require_disk_hex64(rec["candidate_seal_sha256"],
                       "%s.candidate_seal_sha256" % (where,))
    parse_ts(rec["bound_at_utc"], "%s.bound_at_utc" % (where,))


def check_binding_log(records, intent_by_txn=None):
    """绑定日志自洽：一事务一条；候选哈希跨事务唯一；时间单调。

    候选唯一性必须在读取端检查，而不是只靠 append_binding 的写入时检查：
    日志被外部改写、或由历史版本写入异常时，结构合法、时间单调、txn_id 不重复
    的一份日志仍可能把同一候选哈希绑给两个事务。那种日志必须整份失效。

    intent_by_txn 给出时，同时核对绑定候选与"其他事务意图里非空的候选值"是否冲突：
    一个候选 SEAL 哈希不能被两个事务同时认领。
    """
    by_txn = {}
    by_candidate = {}
    for index, rec in enumerate(records, 1):
        where = "候选绑定日志第 %d 行" % index
        check_binding_record(rec, where)
        txn = rec["txn_id"]
        if txn in by_txn:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "同一 txn_id 出现多条候选绑定：%s（%s）" % (txn, where))
        candidate = rec["candidate_seal_sha256"]
        owner = by_candidate.get(candidate)
        if owner is not None and owner != txn:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "候选 SEAL %s 被绑定给多个事务：%s（%s）/ %s"
                   % (candidate, owner[:12], where, txn[:12]))
        by_candidate[candidate] = txn
        by_txn[txn] = rec
    if intent_by_txn is not None:
        for txn, rec in by_txn.items():
            candidate = rec["candidate_seal_sha256"]
            for other, intent in intent_by_txn.items():
                if other == txn:
                    continue
                if intent["candidate_seal_sha256"] == candidate:
                    refuse("REFUSED_INTENT_AMBIGUOUS",
                           "候选 SEAL %s 已绑给事务 %s，却被事务 %s 的意图记录认领"
                           % (candidate, txn[:12], other[:12]))
    _check_monotonic(records, "候选绑定日志", key="bound_at_utc")
    return by_txn


def _read_log(dfd, name, what):
    """日志读取：普通文件，且只允许一个硬链接。

    若日志名是目录外文件的硬链接，追加会同时改写目录外的内容；读侧用同一
    规则检查，避免出现"写时拒绝、读时照读"的不一致。
    """
    try:
        fd = os.open(name, _RD_FLAGS, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            refuse("REFUSED_PATH_UNSAFE", "%s 是符号链接或非普通文件" % (what,))
        refuse("REFUSED_IO", "打不开 %s：%s" % (what, exc))
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode):
            refuse("REFUSED_PATH_UNSAFE", "%s 不是普通文件" % (what,))
        if st.st_nlink != 1:
            refuse("REFUSED_PATH_UNSAFE",
                   "%s 有 %d 个硬链接，拒绝当作日志读取" % (what, st.st_nlink))
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        refuse("REFUSED_IO", "读取 %s 失败：%s" % (what, exc))
    finally:
        os.close(fd)


def load_intent_records(res_fd):
    """读取并整体校验，返回按文件顺序的记录列表。"""
    records = parse_jsonl(_read_log(res_fd, INTENT_NAME, "意图日志"), "意图日志")
    check_intent_log(records)
    return records


def load_terminal_records(res_fd):
    """读取并整体校验，返回按文件顺序的记录列表。"""
    records = parse_jsonl(_read_log(res_fd, TERMINAL_NAME, "处理日志"), "处理日志")
    check_terminal_log(records)
    return records


def _require_exclusive_lock(lock, res_fd, what):
    """写入口的并发前置条件：持锁目录与写入目录必须是同一个 inode。

    只证明"某个目录锁有效"不够：调用方可能持有 A 的有效锁，却把 B 的 fd
    传进来，B 的日志就会在没有锁保护的情况下被写入。因此这里额外做一次
    fstat 身份绑定——锁身份取自持锁 fd 自身，不取自调用方参数。
    """
    if not isinstance(lock, DirLock):
        refuse("REFUSED_LOCK_UNSAFE", "%s 必须在 DirLock 保护下执行" % (what,))
    if not lock.exclusive:
        refuse("REFUSED_LOCK_UNSAFE", "%s 需要独占目录锁，当前为共享锁" % (what,))
    if lock.fd is None:
        refuse("REFUSED_LOCK_UNSAFE", "%s 需要已持有的目录锁，当前未持有" % (what,))
    lock.verify()
    if res_fd is None:
        refuse("REFUSED_LOCK_UNSAFE", "%s 未给出目标目录 fd" % (what,))
    try:
        res_st = os.fstat(res_fd)
        lock_st = os.fstat(lock.fd)
    except OSError as exc:
        refuse("REFUSED_LOCK_UNSAFE", "%s 无法取得目录身份：%s" % (what, exc))
    if not statmod.S_ISDIR(res_st.st_mode):
        refuse("REFUSED_LOCK_UNSAFE", "%s 的目标 fd 不是目录" % (what,))
    if (lock_st.st_dev, lock_st.st_ino) != (res_st.st_dev, res_st.st_ino):
        refuse("REFUSED_LOCK_UNSAFE",
               "%s 的目标目录 %d:%d 与持锁目录 %d:%d 不是同一 inode"
               % (what, res_st.st_dev, res_st.st_ino,
                  lock_st.st_dev, lock_st.st_ino))


def append_intent(res_fd, rec, lock):
    """先校验既有日志与冲突，再追加。调用方必须持有独占 DirLock。"""
    _require_exclusive_lock(lock, res_fd, "追加意图记录")
    check_intent_record(rec, "待追加意图")
    existing = load_intent_records(res_fd)
    _require_time_forward(existing, rec, "written_at_utc", "意图日志",
                          "REFUSED_INTENT_MALFORMED")
    for index, old in enumerate(existing, 1):
        if old["txn_id"] == rec["txn_id"]:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "待追加意图与既有第 %d 行 txn_id 相同：%s"
                   % (index, rec["txn_id"]))
        seal = rec["candidate_seal_sha256"]
        if seal is not None and old["candidate_seal_sha256"] == seal:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "待追加意图的候选 SEAL 已归属既有第 %d 行事务" % (index,))
    lock.verify()
    _append_line(res_fd, INTENT_NAME, canon_bytes(rec) + b"\n")


def append_terminal(res_fd, rec, lock):
    """先校验既有终态日志，再追加。终态与意图的对应关系由第 12 段判定。"""
    _require_exclusive_lock(lock, res_fd, "追加终态记录")
    check_terminal_record(rec, "待追加处理记录")
    existing = load_terminal_records(res_fd)
    _require_time_forward(existing, rec, "written_at_utc", "处理日志",
                          "REFUSED_STATE_MISMATCH")
    for index, old in enumerate(existing, 1):
        if old["txn_id"] == rec["txn_id"]:
            refuse("REFUSED_INTENT_AMBIGUOUS",
                   "待追加终态与既有第 %d 行 txn_id 相同：%s"
                   % (index, rec["txn_id"]))
    lock.verify()
    _append_line(res_fd, TERMINAL_NAME, canon_bytes(rec) + b"\n")


def append_anchor_line(res_fd, line, lock):
    """锚定行追加：锁身份、字段集合、冻结时间顺序全部在写入前判定。

    不能只在这次调用的最后才 verify：锚定行是正式对外证据，写入瞬间的目录
    身份必须是本进程锁住的那个 inode。

    frozen_at_utc 来自 SEAL 而不是写入时钟，但它在锚定日志里仍是时间字段，
    同样受"非递减"约束（允许相等）。比较在 _append_line() 之前完成，拒绝时
    不写任何字节；历史锚定行自身已倒序时拒绝追加并报告，不做自动修复。
    """
    _require_exclusive_lock(lock, res_fd, "追加锚定行")
    try:
        rec = strict_loads(line.decode("utf-8", "strict"), "待追加锚定行")
    except (ValueError, UnicodeDecodeError) as exc:
        refuse("REFUSED_INCONSISTENT", "待追加锚定行无法解析：%s" % (exc,))
    # 与读侧同一套校验：字段集合、逐字段类型、哈希字段十六进制。
    check_anchor_record(rec, "待追加锚定行")
    # 规范编码：写入的字节必须就是 canon_bytes(rec) + 一个换行。否则磁盘内容
    # 与锚定行前像（终态里的 anchor_sha256）会脱钩——前像按 canon 字节算，
    # 而日志里存的是另一串等价 JSON，事后无法用日志字节复核终态指向。
    if canon_bytes(rec) + b"\n" != line:
        refuse("REFUSED_INCONSISTENT",
               "待追加锚定行不是规范编码：必须以 canon 字节加单个换行写入")
    existing = load_anchor_records(res_fd)
    _check_monotonic(existing, "锚定记录", key="frozen_at_utc")
    _require_time_forward(existing, rec, "frozen_at_utc", "锚定记录",
                          "REFUSED_INCONSISTENT")
    _append_line(res_fd, ANCHOR_NAME, line)


def load_binding_records(res_fd):
    """读取并整体校验候选绑定日志，返回按文件顺序的记录列表。"""
    records = parse_jsonl(_read_log(res_fd, BINDING_NAME, "候选绑定日志"),
                          "候选绑定日志")
    check_binding_log(records)
    return records


def append_binding(res_fd, rec, lock):
    """先校验既有绑定日志与冲突，再追加。一事务最多一条绑定。

    写端不维护自己的子集检查，而是把"既有记录 + 待写记录"整体交给
    check_binding_log()：跨事务候选唯一、与其他事务意图候选冲突、时间单调，
    与读取端完全相同。只查"同一 txn_id 重复"和"binding 之间候选重复"，会
    让 run_bind() 先把记录写进去、再由 classify_state() 报冲突——写端就没有
    真正拦住。
    """
    _require_exclusive_lock(lock, res_fd, "追加候选绑定")
    check_binding_record(rec, "待追加候选绑定")
    existing = load_binding_records(res_fd)
    intents = {item["txn_id"]: item for item in load_intent_records(res_fd)}
    intent = intents.get(rec["txn_id"])
    if intent is None:
        refuse("REFUSED_INTENT_MISSING",
               "待追加绑定的事务 %s 没有意图记录" % (rec["txn_id"][:12],))
    intent_candidate = intent["candidate_seal_sha256"]
    if intent_candidate is not None \
            and intent_candidate != rec["candidate_seal_sha256"]:
        refuse("REFUSED_SEAL_INTENT_DIVERGED",
               "待写入绑定候选 %s 与本事务意图承诺的候选值 %s 不一致："
               "绑定一个意图从未承诺的值，等于事后替换事务身份里的候选"
               % (rec["candidate_seal_sha256"][:12], intent_candidate[:12]))
    _require_time_forward(existing, rec, "bound_at_utc", "候选绑定日志",
                          "REFUSED_STATE_MISMATCH")
    if parse_ts(rec["bound_at_utc"], "待追加候选绑定 bound_at_utc") < \
            parse_ts(intent["frozen_at_utc"], "意图记录 frozen_at_utc"):
        refuse("REFUSED_STATE_MISMATCH",
               "待写入绑定时间 %s 早于事务意图的冻结时间 %s：拒绝写入倒序证据"
               % (rec["bound_at_utc"], intent["frozen_at_utc"]))
    check_binding_log(existing + [rec], intents)
    lock.verify()
    _append_line(res_fd, BINDING_NAME, canon_bytes(rec) + b"\n")


# ---------------------------------------------------------------------------
# 11. 归档与 abandon
#
# abandon 不新建事务身份，它终结已有的 freeze 事务，沿用原 txn_id。
# 归档目录 results/_abandoned_seq3/<txn_id>/ 用 O_EXCL 语义创建：已存在即拒绝，
# 不允许把两次 abandon 混进同一个目录。
# _prepared.json 用 link 的 no-replace 语义发布：它是"我准备放弃"的证据，
# 一旦存在就不能被覆盖；manifest 的移动发生在它发布之后，因此中断点可识别。
#
# 写入 scope：归档目录不是 results 本身，不能用"同一 inode"判定。这里改用
# "该 fd 必须等于从同一条 RootChain 重新解析出的归档路径"来绑定——范围仍然是
# 持锁目录之下的确定位置，而不是调用方随便给的一个 fd。
# ---------------------------------------------------------------------------

ARCHIVE_ROOT_NAME = ARCHIVE_ROOT_REL.rsplit("/", 1)[-1]


def _require_lock_scope(lock, chain, expect_rel, fd, what):
    """锁仍然有效，且 fd 就是链上 expect_rel 解析出的那个目录。

    绑定三件事，缺一不可：
      1) chain 必须就是持锁对象自己的那条链——不允许另造一个同名根再解析，
         否则"同一路径"只是字符串巧合，不是同一个目录身份；
      2) lock 仍持有且 exclusive，且 verify() 通过（持锁 inode 未换）；
      3) 从该链重新解析 expect_rel 得到的 inode 必须等于待写 fd 的 inode。
    解析走 §9 的 no-follow 逐级打开，不经过任何跟随符号链接的路径 API。
    """
    if chain is not lock.chain:
        refuse("REFUSED_ARCHIVE_UNSAFE",
               "%s 使用的 RootChain 不是持锁对象自己的链（根身份未绑定）" % (what,))
    if not isinstance(lock, DirLock):
        refuse("REFUSED_LOCK_UNSAFE", "%s 必须在 DirLock 保护下执行" % (what,))
    if not lock.exclusive:
        refuse("REFUSED_LOCK_UNSAFE", "%s 需要独占目录锁" % (what,))
    if lock.fd is None:
        refuse("REFUSED_LOCK_UNSAFE", "%s 需要已持有的目录锁" % (what,))
    lock.verify()
    try:
        ref_fd = chain.open_dir(expect_rel)
    except OSError as exc:
        refuse("REFUSED_ARCHIVE_UNSAFE", "%s 无法解析归档路径 %s：%s"
               % (what, expect_rel, exc))
    try:
        ref_st = os.fstat(ref_fd)
        got_st = os.fstat(fd)
    except OSError as exc:
        refuse("REFUSED_ARCHIVE_UNSAFE", "%s 无法取得目录身份：%s" % (what, exc))
    finally:
        os.close(ref_fd)
    if (ref_st.st_dev, ref_st.st_ino) != (got_st.st_dev, got_st.st_ino):
        refuse("REFUSED_ARCHIVE_UNSAFE",
               "%s 的写入目录不是链上 %s（%d:%d != %d:%d）"
               % (what, expect_rel, got_st.st_dev, got_st.st_ino,
                  ref_st.st_dev, ref_st.st_ino))


def publish_atomic_scoped(chain, lock, dfd, expect_rel, tmp_name, final_name, data):
    """归档目录内的原子发布：scope 校验后走同一套新建/link/读回流程。"""
    _require_lock_scope(lock, chain, expect_rel, dfd, "发布 %s" % (final_name,))
    expect = sha256_bytes(data)
    _write_new_file(dfd, tmp_name, data)
    _publish_link(dfd, tmp_name, final_name)
    back = read_whole_file(dfd, final_name)
    if back is None:
        refuse("REFUSED_WRITE_VERIFY_IO", "发布后读不到 %s" % (final_name,))
    actual = sha256_bytes(back)
    if actual != expect:
        refuse("REFUSED_WRITE_VERIFY_MISMATCH",
               "%s 读回哈希不符：期望 %s，实际 %s" % (final_name, expect, actual))
    try:
        os.unlink(tmp_name, dir_fd=dfd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "删除临时名 %s 失败：%s" % (tmp_name, exc))
    _fsync_dir(dfd, "归档目录")


def archive_rel(txn_id):
    return "%s/%s" % (ARCHIVE_ROOT_REL, txn_id)


def open_archive_txn(chain, txn_id, create):
    """打开（或新建）事务专属归档目录；create 时要求它原本不存在。"""
    rel = archive_rel(txn_id)
    if not create:
        try:
            return chain.open_dir(rel)
        except FileNotFoundError:
            return None
        except OSError as exc:
            refuse("REFUSED_ARCHIVE_UNSAFE", "归档路径不可用 %s：%s" % (rel, exc))
    try:
        fd = chain.open_dir(rel)
    except FileNotFoundError:
        try:
            fd = chain.open_dir(rel, create=True)
        except OSError as exc:
            refuse("REFUSED_ARCHIVE_UNSAFE", "无法创建归档目录 %s：%s" % (rel, exc))
        return fd
    except OSError as exc:
        refuse("REFUSED_ARCHIVE_UNSAFE", "归档路径不可用 %s：%s" % (rel, exc))
    os.close(fd)
    refuse("REFUSED_ARCHIVE_EXISTS", "归档目录已存在：%s" % (rel,))


def move_manifest_into_archive(res_fd, arch_fd, expect_sha, lock):
    """先核对 manifest 哈希，再整体改名进归档；两边目录都 fsync。"""
    st = RootChain.stat_at(res_fd, MANIFEST_NAME)
    if st is None:
        refuse("REFUSED_STATE_MISMATCH", "manifest 不存在，无法执行 AFTER_MANIFEST 归档")
    if not statmod.S_ISREG(st.st_mode):
        refuse("REFUSED_ARCHIVE_UNSAFE", "manifest 不是普通文件")
    if st.st_nlink != 1:
        refuse("REFUSED_ARCHIVE_UNSAFE", "manifest 有 %d 个硬链接" % (st.st_nlink,))
    raw = read_whole_file(res_fd, MANIFEST_NAME, "manifest")
    if sha256_bytes(raw) != expect_sha:
        refuse("REFUSED_MANIFEST_MISMATCH",
               "磁盘 manifest 哈希与意图记录不符，拒绝归档")
    try:
        os.rename(MANIFEST_NAME, ARCHIVED_MANIFEST_NAME,
                  src_dir_fd=res_fd, dst_dir_fd=arch_fd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "manifest 移入归档失败：%s" % (exc,))
    _fsync_dir(res_fd)
    _fsync_dir(arch_fd, "归档目录")
    if RootChain.stat_at(res_fd, MANIFEST_NAME) is not None:
        refuse("REFUSED_WRITE_VERIFY_IO", "归档后源 manifest 仍然存在")
    back = read_whole_file(arch_fd, ARCHIVED_MANIFEST_NAME, "归档 manifest")
    if back is None or sha256_bytes(back) != expect_sha:
        refuse("REFUSED_WRITE_VERIFY_MISMATCH", "归档后 manifest 读回哈希不符")


def build_prepared(txn_id, prev_state, manifest_sha256, archived_rel):
    return {
        "schema": PREPARED_SCHEMA,
        "sequence": SEQUENCE_REQUIRED,
        "txn_id": txn_id,
        "prev_state": prev_state,
        "written_at_utc": now_utc(),
        "manifest_sha256": manifest_sha256,
        "archived_manifest_rel": archived_rel,
    }


# ---------------------------------------------------------------------------
# 12. 状态判定（三层分列：目录 / 活动事务 / 最近终态）
#
# 只读。判定只看"文件是否存在 + 日志记录 + 哈希是否吻合一类可判定关系"，
# 不对缺失的外部事实做推断。任何无法解释的组合一律 INCONSISTENT。
# ---------------------------------------------------------------------------

RES_FD_LABEL = RES_DIR

# 存在性按类型区分：普通文件 / 目录 / 符号链接 / 其他（FIFO、设备、socket）。
# 文件路径只接受 KIND_FILE，目录路径只接受 KIND_DIR；不用一个通用"异常类型"
# 同时覆盖两种预期，否则注释写着"应为普通文件"、代码却接受目录。
KIND_FILE = "FILE"
KIND_DIR = "DIR"
KIND_SYMLINK = "SYMLINK"
KIND_OTHER = "OTHER"

# 产物归属。每个正式产物必须能唯一归属到一个事务；无归属记 ORPHAN，多个候选
# 记 AMBIGUOUS。归属先于状态判定：历史事务只检查它自己的归档证据，不得因为
# 另一个事务写下了新产物而被报告成"已放弃却仍有 manifest"。
OWNER_NONE = "NONE"
OWNER_ORPHAN = "ORPHAN"
OWNER_AMBIGUOUS = "AMBIGUOUS"


def _rel_stat(chain, rel):
    """按链 no-follow 解析，返回 lstat 结果；不存在返回 None。"""
    parts = _rel_parts(rel)
    fd = os.dup(chain.fd)
    try:
        for part in parts[:-1]:
            nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return RootChain.stat_at(fd, parts[-1])
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        refuse("REFUSED_IO", "读取 %s 元数据失败：%s" % (rel, exc))
    finally:
        os.close(fd)


def _kind_of(st):
    if st is None:
        return None
    if statmod.S_ISLNK(st.st_mode):
        return KIND_SYMLINK
    if statmod.S_ISREG(st.st_mode):
        return KIND_FILE
    if statmod.S_ISDIR(st.st_mode):
        return KIND_DIR
    return KIND_OTHER


def _rel_kind(chain, rel):
    return _kind_of(_rel_stat(chain, rel))


def _list_rel(chain, rel):
    """列出目录条目名集合；目录不存在返回 None。分量逐级 no-follow 打开。"""
    parts = _rel_parts(rel)
    fd = os.dup(chain.fd)
    try:
        for part in parts:
            nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return set(os.listdir(fd))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        refuse("REFUSED_IO", "列目录 %s 失败：%s" % (rel, exc))
    finally:
        os.close(fd)


def _type_problem(rel, st, want):
    """类型必须是 want（或不存在）。返回问题文本，正常返回 None。"""
    kind = _kind_of(st)
    if kind is None:
        return None
    if kind == want:
        return None
    return ("%s 的类型是 %s，按写入规则应为 %s"
            "（符号链接、目录、设备均不接受）" % (rel, kind, want))


def _nlink_problem(rel, st, want):
    if st is None or st.st_nlink == want:
        return None
    return "%s 有 %d 个硬链接，应为 %d" % (rel, st.st_nlink, want)


def _same_inode(left, right):
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _extra_entries_problem(rel_dir, entries, allowed):
    extra = sorted(set(entries) - set(allowed))
    if not extra:
        return None
    return "%s 含非预期条目：%s" % (rel_dir, ", ".join(extra))


def _parse_prepared_raw(raw, rel):
    """按证据标准解析 _prepared.json 的字节内容。

    单行、以换行结尾、字段集合与类型全等、且字节必须等于 canon_bytes(rec) + b"\n"。
    只"能解析"不足以当证据：非规范编码一律拒绝。
    """
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1 or len(raw) < 3:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 必须是单行 JSONL（恰一个换行符且位于行尾）" % (rel,))
    try:
        rec = strict_loads(raw[:-1], PREPARED_NAME)
    except ValueError as exc:
        refuse("REFUSED_INTENT_MALFORMED", "%s 不可解析：%s" % (rel, exc))
    _require_keys(rec, PREPARED_KEYS, PREPARED_NAME)
    _require_str(rec, "schema", PREPARED_NAME)
    _require_str(rec, "txn_id", PREPARED_NAME)
    _require_str(rec, "prev_state", PREPARED_NAME)
    _require_str(rec, "written_at_utc", PREPARED_NAME)
    _require_int(rec, "sequence", PREPARED_NAME)
    if rec["schema"] != PREPARED_SCHEMA:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 schema=%r，本工具只接受 %r"
               % (PREPARED_NAME, rec["schema"], PREPARED_SCHEMA))
    if rec["sequence"] != SEQUENCE_REQUIRED:
        refuse("REFUSED_STATE_MISMATCH",
               "%s 的 sequence=%r，本工具只处理序列 %d"
               % (PREPARED_NAME, rec["sequence"], SEQUENCE_REQUIRED))
    if rec["prev_state"] not in ABANDONABLE_PREV_STATES:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 的 prev_state=%r 不在 %s 内：abandon 的中间进度不能当作原事务状态"
               % (PREPARED_NAME, rec["prev_state"], sorted(ABANDONABLE_PREV_STATES)))
    require_disk_hex64(rec["txn_id"], "%s.txn_id" % (PREPARED_NAME,))
    parse_ts(rec["written_at_utc"], "%s.written_at_utc" % (PREPARED_NAME,))
    sha = rec["manifest_sha256"]
    arch = rec["archived_manifest_rel"]
    if sha is None:
        if arch is not None:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 的 manifest_sha256 为空但 archived_manifest_rel 非空" % (PREPARED_NAME,))
    else:
        require_disk_hex64(sha, "%s.manifest_sha256" % (PREPARED_NAME,))
        if not isinstance(arch, str) or not arch:
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 声明了 manifest_sha256 却未给出 archived_manifest_rel" % (PREPARED_NAME,))
        if "/" in arch or arch in (".", ".."):
            refuse("REFUSED_INTENT_MALFORMED",
                   "%s 的 archived_manifest_rel=%r 必须是归档目录内的单层文件名"
                   % (PREPARED_NAME, arch))
    if canon_bytes(rec) + b"\n" != raw:
        refuse("REFUSED_INTENT_MALFORMED",
               "%s 不是规范编码（与 canon_bytes 不同源），拒绝当作正式证据" % (rel,))
    return rec


def parse_prepared_record(chain, rel_txn):
    """读取并校验 _prepared.json；不存在返回 None，不合格一律 Refused。"""
    rel = rel_txn + "/" + PREPARED_NAME
    raw = read_at(chain, rel, PREPARED_NAME)
    if raw is None:
        return None
    return _parse_prepared_raw(raw, rel)


def _load_prepared(chain, rel_dir):
    """只读判定用：把解析失败转成 problems，不抛出。"""
    try:
        rec = parse_prepared_record(chain, rel_dir)
    except Refused as exc:
        return None, ["%s/%s 不可解析：%s" % (rel_dir, PREPARED_NAME, exc.detail)]
    if rec is None:
        return None, ["%s/%s 缺失" % (rel_dir, PREPARED_NAME)]
    return rec, []


def _prepared_semantic_problems(rel_dir, txn_id, rec, manifest_sha):
    """_prepared.json 与它声称的事实是否自洽。

    "是否归档了 manifest"决定 prev_state 与 archived_manifest_rel 的唯一合法
    取值：归档了 manifest 的事务只能来自 AFTER_MANIFEST、归档名只能是
    ARCHIVED_MANIFEST_NAME；没有 manifest 可归档的只能来自 INTENT_ONLY、
    归档名必须为 null。

    这条约束对单份记录独立成立，不靠两份记录互相相等来"证明"合法——
    两份记录可以一致地写入同一个非法状态。archived_manifest_rel 必须与
    实际读取的归档文件名相等：声明 other.sha256 而实际读 manifest.sha256，
    即使哈希对得上，也不能算归档路径正确。
    """
    problems = []
    if rec["txn_id"] != txn_id:
        problems.append("%s 的 txn_id 与归档目录不一致" % (PREPARED_NAME,))
    sha = rec["manifest_sha256"]
    want_prev = ST_AFTER_MANIFEST if sha is not None else ST_INTENT_ONLY
    if rec["prev_state"] != want_prev:
        problems.append(
            "%s 的 prev_state=%s 与归档内容不符（manifest_sha256 %s ⇒ 应为 %s）"
            % (PREPARED_NAME, rec["prev_state"],
               "非空" if sha is not None else "为空", want_prev))
    want_arch = ARCHIVED_MANIFEST_NAME if sha is not None else None
    if rec["archived_manifest_rel"] != want_arch:
        problems.append(
            "%s 的 archived_manifest_rel=%r，按归档约定应为 %r"
            "（声明名与实际读取的归档文件必须是同一个）"
            % (PREPARED_NAME, rec["archived_manifest_rel"], want_arch))
    if sha is not None and manifest_sha is not None and sha != manifest_sha:
        problems.append("%s 记录的 manifest_sha256 与磁盘 manifest 不符"
                        % (PREPARED_NAME,))
    return problems


def _publish_linked_problems(chain, rel_dir, txn_id, manifest_sha,
                             seal_present, anchor_present, require_tmp):
    """link 已建立、manifest 尚未移出 results 的严格条件。

    require_tmp=True：两个名字都在，必须是同一 inode 且 nlink == 2。
    require_tmp=False：临时名已删、正式名 nlink == 1，这是 link 阶段的收尾
    窗口。两者都属 ST_ABANDON_PUBLISH_LINKED，不是 ABANDON_PREPARED——只要
    manifest 还在 results 且归档内没有 manifest.sha256，就还没"准备完成"。

    只凭"两个路径都存在"不足以推断发布阶段：内容必须通过完整解析，且
    txn_id / prev_state / manifest_sha256 与当前事务和磁盘 manifest 一致。
    """
    problems = []
    if seal_present:
        problems.append("%s 所在事务已写出 SEAL：abandon 不得跨越 SEAL" % (rel_dir,))
    if anchor_present:
        problems.append("%s 所在事务已有锚定行：abandon 与提交互斥" % (rel_dir,))
    entries = _list_rel(chain, rel_dir) or set()
    st_p = _rel_stat(chain, rel_dir + "/" + PREPARED_NAME)
    st_t = _rel_stat(chain, rel_dir + "/" + PREPARED_TMP_NAME)
    allowed = [PREPARED_NAME]
    if require_tmp:
        allowed.append(PREPARED_TMP_NAME)
    extra = _extra_entries_problem(rel_dir, entries, allowed)
    if extra:
        problems.append(extra)

    item = _type_problem(rel_dir + "/" + PREPARED_NAME, st_p, KIND_FILE)
    if item:
        problems.append(item)
    if st_p is None:
        problems.append("%s/%s 缺失" % (rel_dir, PREPARED_NAME))
        return problems

    if require_tmp:
        item = _type_problem(rel_dir + "/" + PREPARED_TMP_NAME, st_t, KIND_FILE)
        if item:
            problems.append(item)
        if st_t is None:
            problems.append("%s/%s 缺失：声称 link 已建立却看不到临时名"
                            % (rel_dir, PREPARED_TMP_NAME))
        else:
            item = _nlink_problem(rel_dir + "/" + PREPARED_TMP_NAME, st_t, 2)
            if item:
                problems.append(item + "（link 已发布应为 2）")
            if not _same_inode(st_p, st_t):
                problems.append("%s 与 %s 不是同一个 inode：link 发布未完成，或被替换"
                                % (PREPARED_NAME, PREPARED_TMP_NAME))
    else:
        item = _nlink_problem(rel_dir + "/" + PREPARED_NAME, st_p, 1)
        if item:
            problems.append(item + "（临时名已删，只应剩 1 个链接）")

    rec, prep_problems = _load_prepared(chain, rel_dir)
    problems.extend(prep_problems)
    if rec is not None:
        problems.extend(_prepared_semantic_problems(rel_dir, txn_id, rec, manifest_sha))
    return problems


def _prepare_incomplete_problems(chain, rel_dir, txn_id, manifest_sha,
                                 has_manifest, seal_present, anchor_present):
    """只写了 .tmp、还没 link 的阶段：残留记录必须自证属于本事务。

    本阶段只允许一个条目：_prepared.json.tmp（普通文件、nlink == 1）。残留内容
    必须通过完整解析（含 canonical bytes），且 txn_id / prev_state /
    manifest_sha256 / archived_manifest_rel 与当前事务及磁盘事实一致。

    状态识别（classify_state）与续做（resume_prepare_incomplete）共用本函数，
    不允许两套标准：一个内容损坏、或属于别的事务的 .tmp，不能被报成
    ABANDON_PREPARE_INCOMPLETE。
    """
    problems = []
    if seal_present:
        problems.append("%s 所在事务已写出 SEAL：abandon 不得跨越 SEAL" % (rel_dir,))
    if anchor_present:
        problems.append("%s 所在事务已有锚定行：abandon 与提交互斥" % (rel_dir,))
    entries = _list_rel(chain, rel_dir) or set()
    extra = _extra_entries_problem(rel_dir, entries, [PREPARED_TMP_NAME])
    if extra:
        problems.append(extra + "（本阶段只允许 %s）" % (PREPARED_TMP_NAME,))

    rel_tmp = rel_dir + "/" + PREPARED_TMP_NAME
    st_t = _rel_stat(chain, rel_tmp)
    item = _type_problem(rel_tmp, st_t, KIND_FILE)
    if item:
        problems.append(item)
    item = _nlink_problem(rel_tmp, st_t, 1)
    if item:
        problems.append(item + "（尚未 link，应为 1 个链接）")
    if st_t is None:
        problems.append("%s 缺失" % (rel_tmp,))
        return problems

    try:
        raw = read_at(chain, rel_tmp, PREPARED_TMP_NAME)
    except Refused as exc:
        problems.append("%s 不可读：%s" % (rel_tmp, exc.detail))
        return problems
    if raw is None:
        problems.append("%s 读不到" % (rel_tmp,))
        return problems
    try:
        rec = _parse_prepared_raw(raw, rel_tmp)
    except Refused as exc:
        problems.append("%s 不可解析：%s" % (rel_tmp, exc.detail))
        return problems

    problems.extend(_prepared_semantic_problems(rel_dir, txn_id, rec, manifest_sha))
    want_prev = ST_AFTER_MANIFEST if has_manifest else ST_INTENT_ONLY
    want_sha = manifest_sha if has_manifest else None
    if rec["prev_state"] != want_prev:
        problems.append("残留 %s 的 prev_state=%s，当前事实应为 %s"
                        % (PREPARED_TMP_NAME, rec["prev_state"], want_prev))
    if rec["manifest_sha256"] != want_sha:
        problems.append("残留 %s 的 manifest_sha256=%r，与磁盘 manifest %r 不符"
                        % (PREPARED_TMP_NAME, rec["manifest_sha256"], want_sha))
    return problems


def _archive_evidence_problems(chain, rel_dir, txn_id, terminal=None,
                               seal_present=False, anchor_present=False):
    """归档证据链：目录身份、条目集合、_prepared.json、归档 manifest 字节。

    两处共用同一套真实性标准：
      * 活跃事务的 ABANDON_PREPARED 判定（terminal=None）；
      * 已结束事务的 ABANDONED 终态判定（terminal 给出终态记录）。

    seal_present / anchor_present 只在"该产物按归属规则已判给本事务"时传 True。
    属于其他事务或无所属（ORPHAN）的产物由 classify_state 的归属层报告，
    不在这里反向污染历史事务——否则 A 已放弃、B 后来写 manifest，会把 A 判成
    "放弃后仍有 manifest"。

    终态绑定：v2 终态记录自带 manifest_sha256 与 archived_manifest_rel，
    因此这里逐项核对 txn_id / sequence / prev_state 与两个 manifest 字段，
    不只比 prev_state。v1 终态在 check_terminal_record 阶段就会被拒绝，
    本函数不会静默兼容旧记录。
    """
    problems = []
    st_dir = _rel_stat(chain, rel_dir)
    if st_dir is None:
        return ["归档目录 %s 不存在" % (rel_dir,)]
    if _kind_of(st_dir) != KIND_DIR:
        return ["归档目录 %s 的类型是 %s，应为目录" % (rel_dir, _kind_of(st_dir))]

    entries = _list_rel(chain, rel_dir) or set()
    rec, prep_problems = _load_prepared(chain, rel_dir)
    problems.extend(prep_problems)

    if seal_present:
        problems.append("事务 %s 已放弃，但 SEAL 仍在：放弃与封存互斥" % (txn_id[:12],))
    if anchor_present:
        problems.append("事务 %s 已放弃，但锚定行仍在：放弃与提交互斥" % (txn_id[:12],))

    # 精确条目集合：终态后只允许 _prepared.json（+ 已归档的 manifest）。
    # .tmp 是发布中间产物，终态存在时它就不该还在——不论它是文件、符号链接还是
    # 其他类型，都记 INCONSISTENT，不解释为"终态已写所以免检"。
    # rec 解析失败时不再做"条目集合"判定：此时无法判断哪些条目本该存在，
    # 报"非预期条目"只会与真正的失败原因混在一起。解析失败本身已是 INCONSISTENT。
    if rec is not None:
        allowed = [PREPARED_NAME]
        if rec["manifest_sha256"] is not None:
            allowed.append(ARCHIVED_MANIFEST_NAME)
        extra = _extra_entries_problem(rel_dir, entries, allowed)
        if extra:
            problems.append(extra)

    st_p = _rel_stat(chain, rel_dir + "/" + PREPARED_NAME)
    for item in (_type_problem(rel_dir + "/" + PREPARED_NAME, st_p, KIND_FILE),
                 _nlink_problem(rel_dir + "/" + PREPARED_NAME, st_p, 1)):
        if item:
            problems.append(item)
    if rec is None:
        return problems

    problems.extend(_prepared_semantic_problems(rel_dir, txn_id, rec, None))
    if terminal is not None:
        if terminal["txn_id"] != txn_id:
            problems.append("终态记录的 txn_id 与归档目录不一致")
        if terminal["sequence"] != SEQUENCE_REQUIRED:
            problems.append("终态记录的 sequence=%r，应为 %d"
                            % (terminal["sequence"], SEQUENCE_REQUIRED))
        if rec["prev_state"] != terminal["prev_state"]:
            problems.append("%s 的 prev_state=%s 与终态记录 %s 不一致"
                            % (PREPARED_NAME, rec["prev_state"], terminal["prev_state"]))
        # v2：终态必须独立绑定同一份归档证据，不能只靠 prev_state 对齐。
        if terminal["manifest_sha256"] != rec["manifest_sha256"]:
            problems.append("终态记录的 manifest_sha256 与 %s 记录不一致"
                            % (PREPARED_NAME,))
        if terminal["archived_manifest_rel"] != rec["archived_manifest_rel"]:
            problems.append("终态记录的 archived_manifest_rel 与 %s 记录不一致"
                            % (PREPARED_NAME,))

    sha = rec["manifest_sha256"]
    if sha is None:
        return problems
    arch_rel = rel_dir + "/" + ARCHIVED_MANIFEST_NAME
    st_a = _rel_stat(chain, arch_rel)
    for item in (_type_problem(arch_rel, st_a, KIND_FILE),
                 _nlink_problem(arch_rel, st_a, 1)):
        if item:
            problems.append(item)
    if st_a is None:
        problems.append("归档内缺少 %s，但 %s 声明已归档"
                        % (ARCHIVED_MANIFEST_NAME, PREPARED_NAME))
        return problems
    try:
        raw = read_at(chain, arch_rel, ARCHIVED_MANIFEST_NAME)
    except Refused as exc:
        problems.append("归档 %s 不可读：%s" % (ARCHIVED_MANIFEST_NAME, exc.detail))
        return problems
    if raw is None or sha256_bytes(raw) != sha:
        problems.append("归档 %s 的实际字节哈希与 %s 记录不一致"
                        % (ARCHIVED_MANIFEST_NAME, PREPARED_NAME))
    return problems


def _abandon_stage(chain, txn_id, manifest_present, manifest_sha,
                   seal_present, anchor_present):
    """按归档目录的证据名判 abandon 进度。

    返回 (state, problems)。没有归档目录时 state 为 None。
    每一步都要求相应的文件系统证据成立：类型、inode 关系、nlink、内容与哈希，
    不只判断"某个路径存在"。

    SEAL / 锚定行一旦存在，abandon 的任何阶段都不成立：合法来源只有
    INTENT_ONLY / AFTER_MANIFEST，两者都还没有 SEAL。此处显式判 INCONSISTENT，
    不让"归档证据齐全"覆盖这个冲突。
    """
    rel = archive_rel(txn_id)
    st = _rel_stat(chain, rel)
    if st is None:
        return None, []
    if _kind_of(st) != KIND_DIR:
        return None, ["归档路径 %s 的类型是 %s，应为目录" % (rel, _kind_of(st))]

    if seal_present or anchor_present:
        return ST_INCONSISTENT, [
            "事务 %s 存在 abandon 归档目录，但 results 下已有 %s："
            "放弃与封存/提交互斥，不可能同时成立"
            % (txn_id[:12], "SEAL" if seal_present else "锚定行")]

    entries = _list_rel(chain, rel) or set()
    prepared = PREPARED_NAME in entries
    tmp = PREPARED_TMP_NAME in entries
    archived = ARCHIVED_MANIFEST_NAME in entries

    if prepared:
        if manifest_present:
            # link 阶段：manifest 仍在 results。.tmp 在不在决定"刚 link 完"还是
            # "已清理临时名、等待搬移 manifest"，两者都不是 PREPARED。
            return ST_ABANDON_PUBLISH_LINKED, _publish_linked_problems(
                chain, rel, txn_id, manifest_sha, seal_present, anchor_present,
                require_tmp=tmp)
        rec, prep_problems = _load_prepared(chain, rel)
        if rec is None:
            return ST_INCONSISTENT, prep_problems
        sha = rec["manifest_sha256"]
        if sha is None and archived:
            return ST_INCONSISTENT, [
                "%s 声明未归档 manifest，但归档目录里出现了 %s"
                % (PREPARED_NAME, ARCHIVED_MANIFEST_NAME)]
        if sha is not None and not archived:
            return ST_INCONSISTENT, [
                "%s 声明已归档 manifest，但归档目录里没有 %s"
                % (PREPARED_NAME, ARCHIVED_MANIFEST_NAME)]
        # INTENT_ONLY 放弃本来就没有 manifest：归档里只有 _prepared.json 才是
        # "准备完成"，不是"归档不完整"。是否要求归档 manifest 由记录里的
        # manifest_sha256 决定，不能只看 archived 文件是否存在。
        return ST_ABANDON_PREPARED, _archive_evidence_problems(
            chain, rel, txn_id, terminal=None)
    if tmp:
        return ST_ABANDON_PREPARE_INCOMPLETE, _prepare_incomplete_problems(
            chain, rel, txn_id, manifest_sha, manifest_present,
            seal_present, anchor_present)
    if archived:
        return ST_INCONSISTENT, ["归档目录含 %s 但没有 %s"
                                 % (ARCHIVED_MANIFEST_NAME, PREPARED_NAME)]
    if entries:
        return ST_INCONSISTENT, ["归档目录 %s 的内容无法解释：%s"
                                 % (rel, ", ".join(sorted(entries)))]
    return ST_RESUMABLE_ABANDON, []


def _expected_anchor(chain, seal_sha):
    """由磁盘 SEAL 重建"这次提交应当写出的锚定行"；失败返回 (None, 原因)。

    锚定行是 SEAL 固定块的投影，不是独立填写的记录。因此核对必须用重建结果
    做整表比较，不能维护一份"关键字段子集"：子集必然漏字段，被漏掉的
    frozen_at_utc / superseded_sequence / prereg_sha256 / lifecycle_* 就成了
    可被改写而不被发现的缺口。
    """
    raw = read_at(chain, SEAL_REL, "SEAL")
    if raw is None:
        return None, "SEAL 不存在或读不出，无法重建锚定行"
    try:
        seal = strict_loads(raw.decode("utf-8", "strict"), "SEAL")
    except (ValueError, UnicodeDecodeError) as exc:
        return None, "SEAL 无法解析，无法重建锚定行：%s" % (exc,)
    try:
        return build_anchor_record(seal, seal_sha), None
    except (KeyError, TypeError) as exc:
        return None, "SEAL 缺少锚定行所需字段，无法重建：%r" % (exc,)


def _after_anchor_problems(chain, res_fd, txn_id, manifest_sha, seal_sha, binding):
    """commit 中断续做：只有"缺少 COMMITTED 终态"这一种解释时返回空列表。

    核对方式是从磁盘 SEAL 重建预期锚定行，再与唯一那条 sequence=3 记录
    逐字段比较。任何一项不符都返回问题，由调用方判 INCONSISTENT，不允许续做。
    """
    problems = []
    if binding is None:
        problems.append("事务 %s 已有锚定行但没有候选绑定：无法证明可续做"
                        % (txn_id[:12],))
    elif binding["candidate_seal_sha256"] != seal_sha:
        problems.append("事务 %s 的绑定候选与磁盘 SEAL 不符，不可续做" % (txn_id[:12],))
    try:
        anchors = load_anchor_records(res_fd)
    except Refused as exc:
        return problems + ["锚定记录不可读：%s" % (exc.detail,)]
    seq3 = [rec for rec in anchors if rec["sequence"] == SEQUENCE_REQUIRED]
    if len(seq3) != 1:
        problems.append("序列 3 锚定行有 %d 条，可续做要求恰好 1 条" % (len(seq3),))
        return problems
    rec = seq3[0]
    expected, why = _expected_anchor(chain, seal_sha)
    if expected is None:
        return problems + [why]
    if manifest_sha is None:
        problems.append("manifest 读不出：无法核对锚定行与磁盘 manifest")
    elif expected["manifest_sha256"] != manifest_sha:
        problems.append("SEAL 内的 manifest_sha256 与磁盘 manifest 实际哈希不符")
    for key in sorted(expected):
        if rec[key] != expected[key]:
            problems.append("锚定行 %s 与由磁盘 SEAL 重建的预期值不符（%r != %r）"
                            % (key, rec[key], expected[key]))
    return problems


def classify_state(chain):
    """返回 dict：directory / active_txn / active_state / last_terminal /
    manifest_owner / seal_owner / anchor_owner / problems。

    三层互不推导：
      directory     目录层面有没有未结束事务（CLEAN / ACTIVE / INCONSISTENT）
      active_*      那一个未结束事务是谁、停在哪一步
      last_terminal 处理日志最后一条是什么（NONE / ABANDONED / ANCHORED）
    "已提交过"不改变 directory 的取值，它由最后一个维度表达。

    归属先于判定：先确定 manifest / SEAL / 锚定行分别属于哪个事务，再逐事务
    判状态。v3.3 明确只支持单事务展开——同一时刻最多一个未结束事务；多于一个
    就把产物判为 AMBIGUOUS 并拒绝判定，不靠"全局存在性"猜归属。
    """
    res_fd = chain.open_dir(RES_DIR)
    try:
        intents = load_intent_records(res_fd)
        terminals = load_terminal_records(res_fd)
        by_txn = check_intent_log(intents)
        term_by_txn = check_terminal_log(terminals)
        by_binding = check_binding_log(load_binding_records(res_fd), by_txn)

        problems = []
        st_manifest = _rel_stat(chain, MANIFEST_REL)
        st_seal = _rel_stat(chain, SEAL_REL)
        st_anchor = _rel_stat(chain, ANCHOR_REL)
        for rel, st in ((MANIFEST_REL, st_manifest), (SEAL_REL, st_seal),
                        (ANCHOR_REL, st_anchor)):
            item = _type_problem(rel, st, KIND_FILE)
            if item:
                problems.append(item)
        st_root = _rel_stat(chain, ARCHIVE_ROOT_REL)
        item = _type_problem(ARCHIVE_ROOT_REL, st_root, KIND_DIR)
        if item:
            problems.append(item)

        manifest_present = _kind_of(st_manifest) == KIND_FILE
        seal_present = _kind_of(st_seal) == KIND_FILE
        anchor_present = _kind_of(st_anchor) == KIND_FILE

        manifest_sha = None
        if manifest_present:
            raw = read_at(chain, MANIFEST_REL, "manifest")
            if raw is None:
                problems.append("manifest 存在但读不出内容：无法判定归属与哈希")
            else:
                manifest_sha = sha256_bytes(raw)

        # SEAL 的字节哈希：绑定核对需要它。只判"文件存在"无法发现绑定后被替换。
        seal_sha = None
        if seal_present:
            raw_seal = read_at(chain, SEAL_REL, "SEAL")
            if raw_seal is None:
                problems.append("SEAL 存在但读不出内容：无法核对绑定与落盘")
            else:
                seal_sha = sha256_bytes(raw_seal)

        last_terminal = TS_NONE
        if terminals:
            last_terminal = (TS_ANCHORED if terminals[-1]["kind"] == KIND_COMMITTED
                             else TS_ABANDONED)

        owners = {"manifest": OWNER_NONE, "seal": OWNER_NONE, "anchor": OWNER_NONE}

        def _present_flags():
            return (manifest_present, seal_present, anchor_present)

        def _set_owners(value):
            for name, present in zip(("manifest", "seal", "anchor"), _present_flags()):
                if present:
                    owners[name] = value

        def _result(directory, active_txn, active_state, probs):
            return {
                "directory": directory,
                "active_txn": active_txn,
                "active_state": active_state,
                "last_terminal": last_terminal,
                "manifest_owner": owners["manifest"],
                "seal_owner": owners["seal"],
                "anchor_owner": owners["anchor"],
                "problems": probs,
            }

        # 终态必须能对上一条意图：否则"处理日志说结束"没有任何事务依据。
        # 这一条要在"意图日志为空"的早退之前判，否则孤立的终态记录会被静默忽略。
        for txn in term_by_txn:
            if txn not in by_txn:
                problems.append("处理日志中的事务 %s 没有对应意图记录" % (txn[:12],))
        for txn, bind in by_binding.items():
            intent = by_txn.get(txn)
            if intent is None:
                problems.append("候选绑定记录中的事务 %s 没有对应意图记录" % (txn[:12],))
                continue
            # 跨日志时序：意图先于绑定，绑定先于终态。三个日志各自单调还不够，
            # 否则"先写终态再补绑定"这种倒序也能通过检查。
            if parse_ts(bind["bound_at_utc"], "候选绑定 bound_at_utc") < \
                    parse_ts(intent["frozen_at_utc"], "意图 frozen_at_utc"):
                problems.append("事务 %s 的候选绑定时间早于意图记录" % (txn[:12],))
            term = term_by_txn.get(txn)
            if term is not None and parse_ts(bind["bound_at_utc"], "候选绑定 bound_at_utc") \
                    > parse_ts(term["written_at_utc"], "终态 written_at_utc"):
                problems.append("事务 %s 的候选绑定时间晚于终态记录" % (txn[:12],))

        # 没有意图却出现正式产物，无法解释
        if not by_txn:
            if manifest_present or seal_present or anchor_present:
                _set_owners(OWNER_ORPHAN)
                problems.append("存在 manifest/SEAL/锚定行但意图日志为空："
                                "产物没有事务归属")
            return _result(DIR_INCONSISTENT if problems else DIR_CLEAN,
                           None, ST_NONE, problems)

        open_txns = [txn for txn in by_txn if txn not in term_by_txn]
        committed_txns = [txn for txn, rec in term_by_txn.items()
                          if rec["kind"] == KIND_COMMITTED]

        # 单事务边界：序列 3 一旦 COMMITTED，不得再开新事务。判据是"已提交事务
        # 的意图不是最后一条"，不是"意图总数必须为 1"——先放弃再重试是合法的。
        if committed_txns:
            last_committed = committed_txns[-1]
            order = [rec["txn_id"] for rec in intents]
            if last_committed not in order:
                problems.append("COMMITTED 事务 %s 没有对应意图记录" % (last_committed[:12],))
            elif order.index(last_committed) != len(order) - 1 or open_txns:
                problems.append("序列 3 已 COMMITTED，但之后仍有新的意图/未结束事务："
                                "当前仅支持单事务，拒绝给出判定")

        if len(open_txns) > 1:
            _set_owners(OWNER_AMBIGUOUS)
            problems.append("存在 %d 个未结束事务（%s）：当前仅支持单事务，"
                            "拒绝把产物归属给其中任何一个"
                            % (len(open_txns), ", ".join(t[:12] for t in open_txns)))
            # 已结束事务只查自己的归档内部证据，与归属无关
            for txn, term in term_by_txn.items():
                if term["kind"] == KIND_ABANDONED:
                    problems.extend(_archive_evidence_problems(
                        chain, archive_rel(txn), txn, terminal=term))
            return _result(DIR_INCONSISTENT, None, ST_INCONSISTENT, problems)

        if open_txns:
            _set_owners(open_txns[0])
        elif last_terminal == TS_ANCHORED and committed_txns:
            _set_owners(committed_txns[-1])
        else:
            _set_owners(OWNER_ORPHAN)
            if manifest_present or seal_present or anchor_present:
                problems.append("没有未结束事务，且最后一个终态不是 COMMITTED："
                                "results 下的 manifest/SEAL/锚定行没有事务归属（ORPHAN）")

        active = []
        for txn_id in by_txn:
            term = term_by_txn.get(txn_id)
            if term is not None:
                if term["kind"] == KIND_COMMITTED:
                    missing = [name for name, present in
                               (("manifest", manifest_present), ("SEAL", seal_present),
                                ("锚定行", anchor_present)) if not present]
                    if missing:
                        problems.append("事务 %s 已记为 COMMITTED，但缺少 %s"
                                        % (txn_id[:12], "、".join(missing)))
                    elif manifest_sha is not None \
                            and term["manifest_sha256"] != manifest_sha:
                        problems.append("事务 %s 终态记录的 manifest_sha256 与磁盘 "
                                        "manifest 实际字节哈希不符" % (txn_id[:12],))
                    if term["archived_manifest_rel"] is not None:
                        problems.append("事务 %s 是 COMMITTED，终态却记录了归档路径"
                                        % (txn_id[:12],))
                    if term["candidate_seal_sha256"] != term["sealed_sha256"]:
                        problems.append("事务 %s 终态记录的 candidate_seal_sha256 与 "
                                        "sealed_sha256 不相等：候选值与落盘值不是同一个 SEAL"
                                        % (txn_id[:12],))
                    # 候选值必须能对上意图：终态自己写的候选哈希若与事务意图
                    # 不同，说明终态确认的不是这个事务承诺过的那个 SEAL。
                    bind = by_binding.get(txn_id)
                    if bind is None:
                        problems.append("事务 %s 已 COMMITTED，但没有候选 SEAL 绑定"
                                        "记录：终态里的候选值没有来源" % (txn_id[:12],))
                    elif term["candidate_seal_sha256"] != bind["candidate_seal_sha256"]:
                        problems.append(
                            "事务 %s 终态记录的 candidate_seal_sha256 与绑定记录不一致"
                            "（终态 %r / 绑定 %r）"
                            % (txn_id[:12], term["candidate_seal_sha256"],
                               bind["candidate_seal_sha256"]))
                    # 意图里若也记了候选值（非本流程预设），必须与终态一致。
                    intent_candidate = by_txn[txn_id]["candidate_seal_sha256"]
                    if intent_candidate is not None \
                            and term["candidate_seal_sha256"] != intent_candidate:
                        problems.append(
                            "事务 %s 终态记录的 candidate_seal_sha256 与意图不一致"
                            "（终态 %r / 意图 %r）"
                            % (txn_id[:12], term["candidate_seal_sha256"],
                               intent_candidate))
                else:
                    if txn_id in by_binding:
                        problems.append("事务 %s 已放弃，却存在候选 SEAL 绑定："
                                        "已对外确认的候选值不能随放弃消失"
                                        % (txn_id[:12],))
                    problems.extend(_archive_evidence_problems(
                        chain, archive_rel(txn_id), txn_id, terminal=term))
                continue

            arch_state, arch_problems = _abandon_stage(
                chain, txn_id, manifest_present, manifest_sha,
                seal_present, anchor_present)
            problems.extend(arch_problems)
            if arch_state is not None:
                active.append((txn_id, arch_state))
                continue

            bind = by_binding.get(txn_id)
            if bind is not None:
                intent_candidate = by_txn[txn_id]["candidate_seal_sha256"]
                if intent_candidate is not None \
                        and intent_candidate != bind["candidate_seal_sha256"]:
                    problems.append(
                        "事务 %s 的绑定候选 %s 与意图记录承诺的候选值 %s 不一致"
                        % (txn_id[:12], bind["candidate_seal_sha256"][:12],
                           intent_candidate[:12]))
                    active.append((txn_id, ST_INCONSISTENT))
                    continue
                # 绑定只允许出现在"SEAL 已写出、尚未提交"这一步。缺 SEAL、
                # 候选与磁盘不符、锚定行已写出但终态缺失，三种都要按证据判：
                # 只凭"SEAL 文件存在"返回 AFTER_SEAL，会漏掉绑定后被替换。
                if not seal_present:
                    problems.append("事务 %s 已有候选绑定，但 SEAL 不在："
                                    "绑定声称确认过一个已经不存在的值" % (txn_id[:12],))
                    active.append((txn_id, ST_INCONSISTENT))
                elif seal_sha is None or bind["candidate_seal_sha256"] != seal_sha:
                    problems.append(
                        "事务 %s 的绑定候选 %s 与磁盘 SEAL 实际哈希 %s 不符："
                        "绑定之后 SEAL 被替换，或绑定时就绑错了值"
                        % (txn_id[:12], bind["candidate_seal_sha256"][:12],
                           (seal_sha or "读取失败")[:12]))
                    active.append((txn_id, ST_INCONSISTENT))
                elif anchor_present:
                    resume = _after_anchor_problems(chain, res_fd, txn_id,
                                                    manifest_sha, seal_sha, bind)
                    if resume:
                        problems.extend(resume)
                        active.append((txn_id, ST_INCONSISTENT))
                    else:
                        active.append((txn_id, ST_AFTER_ANCHOR))
                else:
                    active.append((txn_id, ST_AFTER_SEAL))
                continue

            if seal_present and anchor_present:
                active.append((txn_id, ST_INCONSISTENT))
                problems.append("事务 %s 有 SEAL 与锚定行但没有 COMMITTED 终态记录"
                                % (txn_id[:12],))
            elif seal_present:
                active.append((txn_id, ST_AFTER_SEAL))
            elif anchor_present:
                active.append((txn_id, ST_INCONSISTENT))
                problems.append("事务 %s 有锚定行但没有 SEAL 与 COMMITTED 终态记录"
                                % (txn_id[:12],))
            elif manifest_present:
                active.append((txn_id, ST_AFTER_MANIFEST))
            else:
                active.append((txn_id, ST_INTENT_ONLY))

        if not active:
            return _result(DIR_CLEAN if not problems else DIR_INCONSISTENT,
                           None, ST_NONE, problems)

        txn_id, state = active[0]
        if problems:
            state = ST_INCONSISTENT
        return _result(DIR_INCONSISTENT if problems else DIR_ACTIVE,
                       txn_id, state, problems)
    finally:
        os.close(res_fd)


# ---------------------------------------------------------------------------
# 13. 序号 2 基线、输入集合、代码绑定、生命周期门槛、SEAL 构造与核验
#
# 本段只做"取事实并比对"，不写任何文件。写入动作全部在第 14–15 段。
# ---------------------------------------------------------------------------

TOOL_REL = TOOL_NAME
LOCK_NAME = "results/.s5_freeze_v3_3.lock"

SEQ2_BASELINE = {
    "manifest_sha256": SEQ2_MANIFEST_SHA256,
    "seal_sha256": SEQ2_SEAL_SHA256,
    "entry_count": SEQ2_ENTRY_COUNT,
}

# 序号 2 的 26 项：路径 → 哈希。与 manifest 文件内容互为独立锚定，
# 两边任一被改动都会在这里对不上。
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

# 序号 2 冻结件：既不能当输入，也不能被覆盖
SEQ2_FILES = frozenset({
    "results/s5_prereg.json",
    "results/s5_freeze_manifest.sha256",
    "results/s5_SEAL.json",
    "results/S5 预注册审计日志.md",
})

# 序号 3 的 manifest 输入集合：全部为本机文件，逐项必须存在（可选项除外）
INPUTS = [
    "results/s5_prereg_v3.json",
    "s5_budget_v2r2_1.cu",
    "results/dcu_gfx936/s5_budget_v2r2_1_hip.cpp",
    "s5_analyze_v2r2_1.py",
    "s5_analyze_v2r2_1_selftest.py",
    "s5_equiv_lib.py",
    "s5_prereg_v3_draft_v2r2_1.py",
    "s5_freeze_v3_4.py",
    "s5_freeze_v3_4_selftest.py",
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

MANIFEST_OPTIONAL_BINARIES = {
    "binary_sha256_dcu_gfx936": "results/dcu_gfx936/s5_budget_v2r2_1_dcu",
}

BINDING_KEY = "code_binding_r2_2_1"
BINDING_FILES = {
    "s5_budget_v2r2_1.cu": "s5_budget_v2r2_1.cu",
    "s5_analyze_v2r2_1.py": "s5_analyze_v2r2_1.py",
    "s5_analyze_v2r2_1_selftest.py": "s5_analyze_v2r2_1_selftest.py",
    "s5_prereg_v3_draft_v2r2_1.py": "s5_prereg_v3_draft_v2r2_1.py",
    "s5_equiv_lib.py（冻结，未改）": "s5_equiv_lib.py",
    "s5_budget_v2r2_1_hip.cpp（DCU 平台源，hipify 产物）":
        "results/dcu_gfx936/s5_budget_v2r2_1_hip.cpp",
}
BINDING_REMOTE_HASH = {
    "binary_sha256_dcu_gfx936": "results/dcu_gfx936/s5_budget_v2r2_1_dcu",
}
BINDING_SENTINEL = {
    "binary_sha256_remote_sm89": re.compile(r"^NOT_APPLICABLE_[A-Z_]+$"),
}
BINDING_PROSE = ("platform_change_reason", "note")
BINDING_REQUIRED = frozenset(BINDING_FILES) | frozenset(BINDING_REMOTE_HASH) \
    | frozenset(BINDING_SENTINEL)

LIFECYCLE_MAX_AGE_HOURS = 24
LIFECYCLE_STR_FIELDS = ("reclaim_policy", "idle_suspend_policy", "max_runtime_policy",
                        "persistent_storage_path", "evidence_source", "verified_by")
LIFECYCLE_BOOL_FIELDS = ("lifecycle_policy_verified", "persistent_storage_verified",
                         "checkpoint_restore_verified")
# gate 是"11 项全等"的对象：键集合与取值都必须与本次实测一致，多一项少一项都算不符
GATE_KEYS = ("evidence_file", "evidence_sha256", "verified_at_utc", "verified_by",
             "persistent_storage_realpath", "persistent_storage_path",
             "evidence_source", "reclaim_policy", "idle_suspend_policy",
             "max_runtime_policy", "checkpoint_restore_verified")


def read_at(chain, rel, what=None):
    """按链读取普通文件；不存在返回 None。符号链接与非普通文件一律拒绝。"""
    what = what or rel
    parts = _rel_parts(rel)
    fd = os.dup(chain.fd)
    try:
        for part in parts[:-1]:
            nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        try:
            return read_whole_file(fd, parts[-1], what)
        except FileNotFoundError:
            return None
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        refuse("REFUSED_PATH_UNSAFE", "%s 的上级分量不是目录" % (what,))
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            refuse("REFUSED_PATH_UNSAFE", "%s 是符号链接或非普通文件" % (what,))
        refuse("REFUSED_IO", "读取 %s 失败：%s" % (what, exc))
    finally:
        os.close(fd)


def sha256_at(chain, rel, what=None):
    data = read_at(chain, rel, what)
    return None if data is None else sha256_bytes(data)


def load_json_at(chain, rel, what):
    data = read_at(chain, rel, what)
    if data is None:
        return None
    return strict_loads(data.decode("utf-8", "strict"), what)


def check_prereg(prereg, mode):
    """freeze 只接受 FROZEN + execution_approved=true；其他模式不放松这一条。"""
    if not isinstance(prereg, dict):
        refuse("REFUSED_PREREG_STATE", "prereg 顶层不是对象")
    if prereg.get("status") != "FROZEN":
        refuse("REFUSED_PREREG_STATE",
               "prereg.status=%r，正式冻结要求 FROZEN" % (prereg.get("status"),))
    if prereg.get("execution_approved") is not True:
        refuse("REFUSED_PREREG_STATE",
               "prereg.execution_approved=%r，正式冻结要求 true"
               % (prereg.get("execution_approved"),))
    if prereg.get("sequence_planned") != SEQUENCE_REQUIRED:
        refuse("REFUSED_PREREG_MISMATCH",
               "prereg.sequence_planned=%r，应为 %d"
               % (prereg.get("sequence_planned"), SEQUENCE_REQUIRED))
    frozen_at = prereg.get("frozen_at_utc")
    if not isinstance(frozen_at, str) or not frozen_at:
        refuse("REFUSED_PREREG_STATE", "prereg.frozen_at_utc 为空或非字符串")
    parse_ts(frozen_at, "prereg.frozen_at_utc")


def check_isolation(paths, prereg_rel):
    """输入集合不得与序号 2 冻结件、也不得与本工具自己的产物重叠。"""
    forbidden = set(SEQ2_FILES) | {
        MANIFEST_REL, SEAL_REL, ANCHOR_REL, INTENT_REL, TERMINAL_REL,
        LIFECYCLE_REL, RESOLUTION_LOG_REL,
    }
    targets = list(paths) + [prereg_rel]
    for rel in targets:
        if rel in forbidden:
            refuse("REFUSED_PATH_UNSAFE",
                   "输入集合包含冻结件或本工具产物，拒绝当输入：%s" % (rel,))


def resolve_inputs(chain, prereg_rel):
    """返回本次 freeze 的 manifest 输入列表（已排序、去重、逐项存在）。"""
    optional = set(MANIFEST_OPTIONAL_BINARIES.values())
    wanted = [prereg_rel] + [rel for rel in INPUTS if rel != PREREG_DEFAULT_REL]
    seen = []
    for rel in wanted:
        if rel in seen:
            refuse("REFUSED_PARAM_FORMAT", "输入集合重复：%s" % (rel,))
        seen.append(rel)
    check_isolation(seen, prereg_rel)

    missing = []
    present = []
    for rel in seen:
        data = read_at(chain, rel)
        if data is None:
            if rel in optional:
                continue
            missing.append(rel)
            continue
        present.append(rel)
    if missing:
        refuse("REFUSED_MISSING_INPUT",
               "以下输入不存在，无法构成完整 manifest：%s" % ", ".join(missing))
    return sorted(present)


def verify_seq2_chain(chain):
    """序号 2 三件（manifest / SEAL / 26 个文件）+ 审计日志，全部按固定基准核对。"""
    got_manifest = sha256_at(chain, SEQ2_MANIFEST_REL, "序号 2 manifest")
    if got_manifest is None:
        refuse("REFUSED_SEQ2_MISMATCH", "找不到序号 2 manifest：%s" % (SEQ2_MANIFEST_REL,))
    if got_manifest != SEQ2_MANIFEST_SHA256:
        refuse("REFUSED_SEQ2_MANIFEST_MISMATCH",
               "序号 2 manifest 哈希不符：期望 %s 实际 %s（基线被改动）"
               % (SEQ2_MANIFEST_SHA256[:12], got_manifest[:12]))

    raw = read_at(chain, SEQ2_MANIFEST_REL, "序号 2 manifest")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        refuse("REFUSED_SEQ2_MISMATCH", "序号 2 manifest 不是 UTF-8：%s" % (exc,))
    if not text.endswith("\n"):
        refuse("REFUSED_SEQ2_MISMATCH", "序号 2 manifest 末尾缺换行")
    lines = text[:-1].split("\n")
    if len(lines) != SEQ2_ENTRY_COUNT:
        refuse("REFUSED_SEQ2_MISMATCH",
               "序号 2 manifest 条目数=%d，基准为 %d"
               % (len(lines), SEQ2_ENTRY_COUNT))

    seen = {}
    for index, line in enumerate(lines, 1):
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            refuse("REFUSED_SEQ2_MISMATCH", "第 %d 行无法解析：%r" % (index, line))
        digest, rel = parts[0].lower(), parts[1].lstrip("*").strip()
        if not is_hex64(digest):
            refuse("REFUSED_SEQ2_MISMATCH", "第 %d 行哈希格式不合规：%s" % (index, rel))
        if rel.startswith("./"):
            rel = rel[2:]
        if rel in seen:
            refuse("REFUSED_SEQ2_MISMATCH", "序号 2 manifest 重复条目：%s" % (rel,))
        seen[rel] = digest

    if set(seen) != set(SEQ2_EXPECTED):
        refuse("REFUSED_SEQ2_MANIFEST_MISMATCH",
               "序号 2 manifest 路径集合与基准不一致：缺 %s；多 %s"
               % (sorted(set(SEQ2_EXPECTED) - set(seen))[:5],
                  sorted(set(seen) - set(SEQ2_EXPECTED))[:5]))
    diff = [rel for rel in SEQ2_EXPECTED if seen.get(rel) != SEQ2_EXPECTED[rel]]
    if diff:
        refuse("REFUSED_SEQ2_MANIFEST_MISMATCH",
               "序号 2 manifest 哈希与基准不一致：%s" % ", ".join(sorted(diff)[:5]))

    bad = []
    for rel, expect in sorted(SEQ2_EXPECTED.items()):
        got = sha256_at(chain, rel)
        if got is None:
            bad.append("缺失 " + rel)
        elif got != expect:
            bad.append("哈希不符 " + rel)
    if bad:
        refuse("REFUSED_SEQ2_MISMATCH", "序号 2 文件复核失败：%s" % "; ".join(bad[:5]))

    got_seal = sha256_at(chain, SEQ2_SEAL_REL, "序号 2 SEAL")
    if got_seal is None:
        refuse("REFUSED_SEQ2_MISMATCH", "找不到序号 2 SEAL：%s" % (SEQ2_SEAL_REL,))
    if got_seal != SEQ2_SEAL_SHA256:
        refuse("REFUSED_SEQ2_SEAL_MISMATCH",
               "序号 2 SEAL 哈希不符：期望 %s 实际 %s"
               % (SEQ2_SEAL_SHA256[:12], got_seal[:12]))

    seal = load_json_at(chain, SEQ2_SEAL_REL, "序号 2 SEAL")
    if not isinstance(seal, dict):
        refuse("REFUSED_SEQ2_MISMATCH", "序号 2 SEAL 顶层不是对象")
    for key, want in SEQ2_SEAL_META.items():
        if seal.get(key) != want:
            refuse("REFUSED_SEQ2_SEAL_MISMATCH",
                   "序号 2 SEAL 的 %s=%r，基准为 %r" % (key, seal.get(key), want))
    return SEQ2_ENTRY_COUNT, got_seal


def check_bindings(chain, prereg, allow_remote_unverified):
    """代码绑定：显式白名单，未知键/缺键/文件缺失/格式不合规一律拒绝。"""
    binding = prereg.get(BINDING_KEY)
    if not isinstance(binding, dict) or not binding:
        refuse("REFUSED_BINDING_BLOCK_MISSING",
               "prereg 缺少非空的 %s 块，代码绑定无法验证" % (BINDING_KEY,))

    allowed = (frozenset(BINDING_FILES) | frozenset(BINDING_REMOTE_HASH)
               | frozenset(BINDING_SENTINEL) | frozenset(BINDING_PROSE))
    unknown = sorted(set(binding) - allowed)
    if unknown:
        refuse("REFUSED_BINDING_UNKNOWN_KEY",
               "绑定块含未声明的键（不允许靠长度启发式跳过）：%s" % ", ".join(unknown))
    missing_keys = sorted(BINDING_REQUIRED - set(binding))
    if missing_keys:
        refuse("REFUSED_BINDING_KEY_MISSING",
               "绑定块缺少必需键：%s" % ", ".join(missing_keys))

    problems = []
    for key, rel in sorted(BINDING_FILES.items()):
        val = binding.get(key)
        if not isinstance(val, str) or not is_hex64(val):
            problems.append("%s 的值不是 64 位小写十六进制" % (key,))
            continue
        got = sha256_at(chain, rel)
        if got is None:
            problems.append("%s 的绑定文件不存在：%s" % (key, rel))
        elif got != val:
            problems.append("%s 哈希不符：期望 %s 实际 %s" % (rel, val[:12], got[:12]))

    for key, pattern in sorted(BINDING_SENTINEL.items()):
        val = binding.get(key)
        if not isinstance(val, str) or pattern.match(val) is None:
            problems.append("%s 哨兵值不合规：%r（必需键，允许 NOT_APPLICABLE_[A-Z_]+）"
                            % (key, val))

    for key in BINDING_PROSE:
        if key in binding and not isinstance(binding[key], str):
            problems.append("%s 说明性字段必须是字符串" % (key,))

    remote_notes = []
    for key, rel in sorted(BINDING_REMOTE_HASH.items()):
        val = binding.get(key)
        if not isinstance(val, str) or not is_hex64(val):
            problems.append("%s 的值不是 64 位小写十六进制" % (key,))
            continue
        got = sha256_at(chain, rel)
        if got is not None:
            if got != val:
                problems.append("%s 与本地二进制不符：期望 %s 实际 %s"
                                % (key, val[:12], got[:12]))
        elif not allow_remote_unverified:
            problems.append("%s 记录了哈希但本地无该二进制（%s）；如确实无法取得，"
                            "须显式加 --allow-remote-unverified 并记入降级清单"
                            % (key, rel))
        else:
            remote_notes.append("%s（%s）哈希仅格式校验，二进制不在本地，"
                                "标记 REMOTE_UNVERIFIED" % (key, rel))

    if problems:
        refuse("REFUSED_BINDING_MISMATCH", "代码绑定校验失败：" + "; ".join(problems))
    return sorted(remote_notes)


def check_container_lifecycle(chain):
    """形式门槛：只证明证据齐全且自洽，不证明容器事实。"""
    code = "REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED"
    st = None
    parts = _rel_parts(LIFECYCLE_REL)
    fd = os.dup(chain.fd)
    try:
        for part in parts[:-1]:
            nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        st = RootChain.stat_at(fd, parts[-1])
    finally:
        os.close(fd)
    if st is None:
        refuse(code, "缺少容器生命周期与持久化证据：%s" % (LIFECYCLE_REL,))
    if not statmod.S_ISREG(st.st_mode):
        refuse(code, "证据文件不是普通文件：%s" % (LIFECYCLE_REL,))

    raw = read_at(chain, LIFECYCLE_REL, "生命周期证据")
    ev = strict_loads(raw.decode("utf-8", "strict"), "生命周期证据")
    if not isinstance(ev, dict):
        refuse(code, "证据文件顶层不是对象")

    need = LIFECYCLE_STR_FIELDS + LIFECYCLE_BOOL_FIELDS + ("verified_at_utc",)
    missing = [key for key in need if key not in ev]
    if missing:
        refuse(code, "证据缺少字段：%s" % ", ".join(missing))
    for key in LIFECYCLE_STR_FIELDS:
        if not isinstance(ev[key], str) or not ev[key].strip():
            refuse(code, "字段 %s 必须是非空字符串，实际为 %r" % (key, ev[key]))
    for key in LIFECYCLE_BOOL_FIELDS:
        if ev[key] is not True:
            refuse(code, "字段 %s 必须恰为 true，实际为 %r" % (key, ev[key]))

    path = ev["persistent_storage_path"]
    if not os.path.isabs(path):
        refuse(code, "persistent_storage_path 必须是绝对路径：%r" % (path,))
    norm = os.path.normpath(path)
    if norm == "/workspace" or norm.startswith("/workspace" + os.sep):
        refuse(code, "persistent_storage_path 落在 /workspace（容器 overlay）：%r" % (path,))
    real = os.path.realpath(path)
    if real == "/workspace" or real.startswith("/workspace" + os.sep):
        refuse(code, "persistent_storage_path 解析后落在 /workspace：%r → %s"
               % (path, real))
    if "/containerd/" in real or "/overlay" in real:
        refuse(code, "persistent_storage_path 解析后仍在容器 overlay 下：%s" % (real,))

    ts = parse_ts(ev["verified_at_utc"], "verified_at_utc")
    age_h = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
    if age_h < -0.25:
        refuse(code, "verified_at_utc 位于未来：%s" % (ev["verified_at_utc"],))
    if age_h > LIFECYCLE_MAX_AGE_HOURS:
        refuse(code, "证据已陈旧：距今 %.1f h，超过 %d h"
               % (age_h, LIFECYCLE_MAX_AGE_HOURS))
    return sha256_bytes(raw), ev, real


def lifecycle_gate(ev, ev_sha, ev_real):
    """把证据压成 11 项 gate；SEAL 里存的就是它，核验时逐项全等。

    verified_by 只是声明值：它记录责任人，不构成证据真实性的独立证明。
    本工具无法验证"是谁填的"，只能验证"填的人和当时声称的一致"。
    """
    return {
        "evidence_file": LIFECYCLE_REL,
        "evidence_sha256": ev_sha,
        "verified_at_utc": ev["verified_at_utc"],
        "verified_by": ev["verified_by"],
        "persistent_storage_realpath": ev_real,
        "persistent_storage_path": ev["persistent_storage_path"],
        "evidence_source": ev["evidence_source"],
        "reclaim_policy": ev["reclaim_policy"],
        "idle_suspend_policy": ev["idle_suspend_policy"],
        "max_runtime_policy": ev["max_runtime_policy"],
        "checkpoint_restore_verified": True,
    }


def collect_manifest(chain, inputs):
    entries = []
    for rel in inputs:
        got = sha256_at(chain, rel)
        if got is None:
            refuse("REFUSED_MISSING_INPUT", "收集 manifest 时输入消失：%s" % (rel,))
        entries.append((got, rel))
    return entries


def build_manifest_text(entries):
    return "".join("%s  %s\n" % (digest, rel) for digest, rel in entries)


def build_seal(ctx):
    return {
        "schema": SEAL_SCHEMA,
        "sequence": SEQUENCE_REQUIRED,
        "rehearsal": False,
        "frozen_at_utc": ctx["frozen_at"],
        "prereg_sha256": ctx["prereg_sha"],
        "manifest_sha256": ctx["manifest_sha"],
        "manifest_entry_count": ctx["manifest_count"],
        "platform": PLATFORM,
        "supersedes": {"sequence": SEQ_PREV, "seal_sha256": ctx["prev_seal_sha"]},
        "self_hash_rule": SELF_HASH_RULE,
        "tool": {"name": TOOL_NAME, "sha256": ctx["tool_sha"]},
        "lifecycle_gate": ctx["gate"],
        "lifecycle_gate_scope": GATE_SCOPE,
        "seq2_baseline": dict(SEQ2_BASELINE),
        "optional_binaries": ctx["optional_binaries"],
        "degraded_checks": ctx["remote_notes"],
    }


SEAL_KEYS = frozenset({
    "schema", "sequence", "rehearsal", "frozen_at_utc", "prereg_sha256",
    "manifest_sha256", "manifest_entry_count", "platform", "supersedes",
    "self_hash_rule", "tool", "lifecycle_gate", "lifecycle_gate_scope",
    "seq2_baseline", "optional_binaries", "degraded_checks",
})


def seal_problems(seal, ctx, manifest_bytes, tool_sha, prereg_sha):
    """SEAL 自洽性：字段集合、类型、与"按预期输入复算"的结果逐项对照。

    返回问题列表（不抛异常），由调用方决定是拒绝还是逐条打印。
    """
    problems = []
    if not isinstance(seal, dict):
        return ["SEAL 顶层不是对象"]
    if set(seal) != SEAL_KEYS:
        problems.append("SEAL 字段集合不符：缺 %s；多 %s"
                        % (sorted(SEAL_KEYS - set(seal)), sorted(set(seal) - SEAL_KEYS)))
    if seal.get("schema") != SEAL_SCHEMA:
        problems.append("SEAL schema=%r，应为 %r" % (seal.get("schema"), SEAL_SCHEMA))
    if seal.get("sequence") != SEQUENCE_REQUIRED:
        problems.append("SEAL sequence=%r，应为 %d"
                        % (seal.get("sequence"), SEQUENCE_REQUIRED))
    if seal.get("rehearsal") is not False:
        problems.append("SEAL rehearsal=%r，正式 SEAL 要求 false"
                        % (seal.get("rehearsal"),))
    if seal.get("platform") != PLATFORM:
        problems.append("SEAL platform=%r，应为 %r" % (seal.get("platform"), PLATFORM))
    if seal.get("self_hash_rule") != SELF_HASH_RULE:
        problems.append("SEAL self_hash_rule 与固定口径不符")
    if seal.get("lifecycle_gate_scope") != GATE_SCOPE:
        problems.append("SEAL lifecycle_gate_scope 与固定口径不符")

    frozen_at = seal.get("frozen_at_utc")
    if not isinstance(frozen_at, str):
        problems.append("SEAL frozen_at_utc 不是字符串")
    else:
        try:
            parse_ts(frozen_at, "SEAL.frozen_at_utc")
        except Refused as exc:
            problems.append("SEAL frozen_at_utc 不可解析：%s" % (exc.detail,))

    sup = seal.get("supersedes")
    if not isinstance(sup, dict) or set(sup) != {"sequence", "seal_sha256"}:
        problems.append("SEAL supersedes 结构不符")
    else:
        if sup.get("sequence") != SEQ_PREV:
            problems.append("SEAL supersedes.sequence=%r，应为 %d"
                            % (sup.get("sequence"), SEQ_PREV))
        if sup.get("seal_sha256") != SEQ2_SEAL_SHA256:
            problems.append("SEAL supersedes.seal_sha256 与序号 2 固定基准不符")

    tool = seal.get("tool")
    if not isinstance(tool, dict) or set(tool) != {"name", "sha256"}:
        problems.append("SEAL tool 结构不符")
    else:
        if tool.get("name") != TOOL_NAME:
            problems.append("SEAL tool.name=%r，应为 %r" % (tool.get("name"), TOOL_NAME))
        if tool.get("sha256") != tool_sha:
            problems.append("SEAL 记录的工具哈希与当前工具不符（工具已被改动）")

    if seal.get("prereg_sha256") != prereg_sha:
        problems.append("SEAL 记录的 prereg 哈希与磁盘不符")
    if seal.get("seq2_baseline") != SEQ2_BASELINE:
        problems.append("SEAL seq2_baseline 与固定基准不符")

    digest = hashlib.sha256(manifest_bytes).hexdigest()
    if seal.get("manifest_sha256") != digest:
        problems.append("SEAL 记录的 manifest 哈希与按预期输入复算的 manifest 不符")
    if seal.get("manifest_entry_count") != len(manifest_bytes.split(b"\n")) - 1:
        problems.append("SEAL 记录的 manifest 条目数与复算不符")

    gate = seal.get("lifecycle_gate")
    if not isinstance(gate, dict):
        problems.append("SEAL lifecycle_gate 不是对象")
    elif set(gate) != set(GATE_KEYS):
        problems.append("SEAL lifecycle_gate 字段集合不符：缺 %s；多 %s"
                        % (sorted(set(GATE_KEYS) - set(gate)),
                           sorted(set(gate) - set(GATE_KEYS))))
    else:
        expect = lifecycle_gate(ctx["ev"], ctx["ev_sha"], ctx["ev_real"])
        diff = [key for key in GATE_KEYS if gate.get(key) != expect[key]]
        if diff:
            problems.append("SEAL lifecycle_gate 与当前证据不符：%s" % ", ".join(diff))

    if seal.get("optional_binaries") != ctx["optional_binaries"]:
        problems.append("SEAL optional_binaries 与本次复算不符（本地二进制收录状态变了）")
    if seal.get("degraded_checks") != ctx["remote_notes"]:
        problems.append("SEAL degraded_checks 与本次重新核对结果不符")
    return problems


# ---------------------------------------------------------------------------
# 14. commit：把 AFTER_SEAL 推到 ANCHORED
#
# 外部哈希是唯一信任根：commit 必须由审核者从独立渠道给出 SEAL 的 64 位十六
# 进制，工具不接受"从磁盘 SEAL 自动读取"作为期望值。缺这一步就退回循环论证，
# 因此 --expected-seal-sha256 缺失是用法错误，不是可以默认省略的项。
#
# 写入顺序：锚定行 → 终态记录。反过来会先宣称事务已提交、再补外部锚定，
# 中断后无法区分"提交成功"和"只说提交成功"。
# ---------------------------------------------------------------------------

ANCHOR_NAME = ANCHOR_REL.rsplit("/", 1)[-1]
MANIFEST_NAME = MANIFEST_REL.rsplit("/", 1)[-1]
SEAL_NAME = SEAL_REL.rsplit("/", 1)[-1]
MANIFEST_TMP = MANIFEST_NAME + ".tmp"
SEAL_TMP = SEAL_NAME + ".tmp"

ANCHOR_FIELDS = {
    "sequence": int,
    "seal_file": str,
    "seal_sha256": str,
    "frozen_at_utc": str,
    "superseded_sequence": int,
    "superseded_seal_sha256": str,
    "manifest_sha256": str,
    "prereg_sha256": str,
    "tool_sha256": str,
    "rehearsal": bool,
    "lifecycle_evidence_sha256": str,
    "lifecycle_verified_at_utc": str,
}
ANCHOR_HEX_KEYS = ("seal_sha256", "superseded_seal_sha256", "manifest_sha256",
                   "prereg_sha256", "tool_sha256", "lifecycle_evidence_sha256")


def check_anchor_record(obj, where):
    """单条锚定记录的完整校验：字段集合、逐字段类型、哈希字段十六进制。

    读侧与写侧共用这一个函数。只在读侧校验，写入入口就成了绕过校验的旁路；
    只在写侧校验，被外部改写的日志就得不到同等对待。两边必须是同一套规则。
    """
    if not isinstance(obj, dict):
        refuse("REFUSED_INCONSISTENT", "%s 是合法 JSON 但顶层不是对象" % (where,))
    if set(obj) != set(ANCHOR_FIELDS):
        refuse("REFUSED_INCONSISTENT",
               "%s 字段集合不符：缺 %s；多 %s"
               % (where, sorted(set(ANCHOR_FIELDS) - set(obj)),
                  sorted(set(obj) - set(ANCHOR_FIELDS))))
    for key, typ in ANCHOR_FIELDS.items():
        if not isinstance(obj[key], typ) or isinstance(obj[key], bool) and typ is int:
            refuse("REFUSED_INCONSISTENT",
                   "%s 字段 %s 类型不符：%r" % (where, key, obj[key]))
    for key in ANCHOR_HEX_KEYS:
        require_disk_hex64(obj[key], "%s %s" % (where, key),
                           reason="REFUSED_INCONSISTENT")


def load_anchor_records(res_fd):
    """读锚定记录并逐条校验字段集合与类型；不存在返回 []。"""
    raw = _read_log(res_fd, ANCHOR_NAME, "锚定记录")
    if raw is None:
        return []
    if raw and not raw.endswith(b"\n"):
        refuse("REFUSED_INCONSISTENT",
               "锚定记录末尾没有换行，追加会拼接成非法 JSON；拒绝而不是自动修补")
    records = []
    for index, line in enumerate(raw.decode("utf-8").split("\n"), 1):
        if not line.strip():
            continue
        obj = strict_loads(line, "锚定记录第 %d 行" % (index,))
        check_anchor_record(obj, "锚定记录第 %d 行" % (index,))
        records.append(obj)
    return records


def anchor_line_sha256(rec):
    """锚定行的哈希前像：该行 12 个字段的 canon 字节，再接一个换行。

    行内没有 anchor_sha256 这个字段，所以不存在"把含自身哈希的记录再做哈希"的
    自引用：anchor_sha256 只出现在终态记录（处理日志）里，指向这一行的字节。
    前像因而是确定的：json.dumps(sort_keys=True, separators=(",",":"),
    ensure_ascii=False, allow_nan=False) 的 UTF-8 字节 + b"\n"。
    """
    return sha256_bytes(canon_bytes(rec) + b"\n")


def build_anchor_record(seal, seal_sha):
    """锚定行：12 个字段，不含 anchor_sha256（该字段在终态记录里）。

    字段全部来自 SEAL 的固定块与序号 2 常量，不接受调用方自由填写。
    """
    gate = seal["lifecycle_gate"]
    return {
        "sequence": seal["sequence"],
        "seal_file": SEAL_REL,
        "seal_sha256": seal_sha,
        "frozen_at_utc": seal["frozen_at_utc"],
        "superseded_sequence": SEQ_PREV,
        "superseded_seal_sha256": SEQ2_SEAL_SHA256,
        "manifest_sha256": seal["manifest_sha256"],
        "prereg_sha256": seal["prereg_sha256"],
        "tool_sha256": seal["tool"]["sha256"],
        "rehearsal": seal["rehearsal"],
        "lifecycle_evidence_sha256": gate["evidence_sha256"],
        "lifecycle_verified_at_utc": gate["verified_at_utc"],
    }


def check_anchor_baseline(records):
    """已存在的锚定行只能是序号 2，且必须与固定基准逐字段相符。"""
    for index, rec in enumerate(records, 1):
        if rec["sequence"] == SEQUENCE_REQUIRED:
            # 序号 3 的行不在这里判：它要么是本次待写入的行，要么是
            # commit 中断后的续做行，两种情形都由调用方逐字段与本次外部哈希比对。
            continue
        if rec["sequence"] != SEQ_PREV:
            refuse("REFUSED_INCONSISTENT",
                   "锚定记录第 %d 行 sequence=%r 既非 %d 也非 %d"
                   % (index, rec["sequence"], SEQ_PREV, SEQUENCE_REQUIRED))
        for key, want in (("seal_sha256", SEQ2_SEAL_SHA256),
                          ("superseded_sequence", SEQ_PREV),
                          ("superseded_seal_sha256", SEQ2_SEAL_SHA256),
                          ("manifest_sha256", SEQ2_MANIFEST_SHA256),
                          ("prereg_sha256", SEQ2_EXPECTED["results/s5_prereg.json"])):
            if rec[key] != want:
                refuse("REFUSED_INCONSISTENT",
                       "锚定记录第 %d 行 %s 与序号 2 固定基准不符：%r"
                       % (index, key, rec[key]))


def run_commit(chain, prereg_rel, expected_seal_sha, txn_id,
               allow_remote_unverified):
    """C1–C13 顺序执行，任一步失败即停，不留部分提交。"""
    expected_seal_sha = require_param_hex64(expected_seal_sha, "--expected-seal-sha256")
    txn_id = require_param_hex64(txn_id, "--txn-id")

    probe_platform(need_write=True)

    res_fd = chain.open_dir(RES_DIR)
    lock = DirLock(chain, exclusive=True)
    try:
        lock.acquire()

        # C1 状态：只接受 AFTER_SEAL，或显式的 AFTER_ANCHOR（锚定行已写、终态缺失）。
        # 通用 INCONSISTENT 一律拒绝：它可能来自归档证据损坏、归属冲突、绑定与
        # 磁盘事实矛盾等完全不同的原因，不能当作"可以接着写"。
        state = classify_state(chain)
        if state["active_state"] not in (ST_AFTER_SEAL, ST_AFTER_ANCHOR):
            refuse("REFUSED_STATE_MISMATCH",
                   "commit 只接受 %s / %s（实测 %s）"
                   % (ST_AFTER_SEAL, ST_AFTER_ANCHOR, state["active_state"]))
        if state["directory"] == DIR_INCONSISTENT or state["problems"]:
            refuse("REFUSED_INCONSISTENT",
                   "目录状态不一致，拒绝提交：%s" % "; ".join(state["problems"]))
        if state["active_txn"] != txn_id:
            refuse("REFUSED_INTENT_MISMATCH",
                   "实测活动事务 %r 与 --txn-id %s 不一致"
                   % (state["active_txn"], txn_id))

        intents = {rec["txn_id"]: rec for rec in load_intent_records(res_fd)}
        intent = intents.get(txn_id)
        if intent is None:
            refuse("REFUSED_INTENT_MISSING", "找不到事务 %s 的意图记录" % (txn_id,))
        if intent["op"] != "freeze":
            refuse("REFUSED_INTENT_MISMATCH",
                   "事务 %s 的意图 op=%r，commit 只终结 freeze 事务"
                   % (txn_id, intent["op"]))
        terminals = load_terminal_records(res_fd)
        for rec in terminals:
            if rec["txn_id"] == txn_id:
                refuse("REFUSED_STATE_MISMATCH",
                       "事务 %s 已有终态记录 %s，不得重复提交"
                       % (txn_id, rec["kind"]))

        # C2/C3 外部信任根：磁盘 SEAL 必须等于审核者给出的哈希
        seal_bytes_on_disk = read_at(chain, SEAL_REL, "SEAL")
        if seal_bytes_on_disk is None:
            refuse("REFUSED_STATE_MISMATCH", "SEAL 不存在，无法提交")
        disk_seal_sha = sha256_bytes(seal_bytes_on_disk)
        if disk_seal_sha != expected_seal_sha:
            refuse("REFUSED_EXTERNAL_HASH_MISMATCH",
                   "磁盘 SEAL 哈希 %s 与外部期望 %s 不符（SEAL 被替换或外部值记错，"
                   "两种情况都必须停下）" % (disk_seal_sha[:12], expected_seal_sha[:12]))

        seal = strict_loads(seal_bytes_on_disk.decode("utf-8", "strict"), "SEAL")

        # C4 SEAL 与意图不得分叉
        if intent["candidate_seal_sha256"] is not None \
                and intent["candidate_seal_sha256"] != disk_seal_sha:
            refuse("REFUSED_SEAL_INTENT_DIVERGED",
                   "意图记录的候选 SEAL %s 与磁盘 %s 不符"
                   % (intent["candidate_seal_sha256"][:12], disk_seal_sha[:12]))
        if intent["manifest_sha256"] is not None \
                and isinstance(seal, dict) \
                and intent["manifest_sha256"] != seal.get("manifest_sha256"):
            refuse("REFUSED_SEAL_INTENT_DIVERGED",
                   "意图记录的 manifest 哈希与 SEAL 内记录不符")

        # C5/C6 复算：SEAL 必须与"按预期输入重算"的结果逐项一致
        ctx = build_context(chain, prereg_rel, allow_remote_unverified,
                            prereg=load_json_at(chain, prereg_rel, "prereg"))
        manifest_bytes = build_manifest_text(collect_manifest(chain, ctx["inputs"])) \
            .encode("utf-8")
        on_disk_manifest = read_at(chain, MANIFEST_REL, "manifest")
        if on_disk_manifest is None:
            refuse("REFUSED_STATE_MISMATCH", "manifest 不存在，无法提交")
        if on_disk_manifest != manifest_bytes:
            refuse("REFUSED_MANIFEST_MISMATCH",
                   "磁盘 manifest 与按预期输入复算的结果不同"
                   "（可能被换成哈希自洽但内容不符的清单）")
        problems = seal_problems(seal, ctx, manifest_bytes, ctx["tool_sha"],
                                 ctx["prereg_sha"])
        if problems:
            refuse("REFUSED_SEAL_UNTRUSTED",
                   "SEAL 自洽性核验失败：%s" % "; ".join(problems))

        # C7 候选来源：任何不可逆写入之前必须完成全部候选核对。
        # candidate 只能取自 bind-seal 写入的绑定记录，sealed 只能取自磁盘字节。
        # 两者语义不同，禁止用同一变量顶替；这里同时核对意图里的候选值（若有）。
        binding = {rec["txn_id"]: rec for rec in load_binding_records(res_fd)}.get(txn_id)
        if binding is None:
            refuse("REFUSED_INTENT_MISMATCH",
                   "事务 %s 没有候选 SEAL 绑定记录：COMMITTED 终态要求 candidate "
                   "来自已绑定的候选值，须先执行 bind-seal" % (txn_id[:12],))
        binding_candidate = binding["candidate_seal_sha256"]
        if intent["candidate_seal_sha256"] is not None \
                and intent["candidate_seal_sha256"] != binding_candidate:
            refuse("REFUSED_SEAL_INTENT_DIVERGED",
                   "意图记录的候选 SEAL 与绑定记录不一致")
        # 绑定是"提交前某个时刻磁盘 SEAL 的哈希"。这一步若不等，只有两种解释：
        # 绑定之后 SEAL 被替换，或绑定时就绑错了值。两种都必须停下——而且必须在
        # 写出锚定行之前停下，否则拒绝会留下"有锚定行、无终态"的残局。
        if binding_candidate != disk_seal_sha:
            refuse("REFUSED_SEAL_INTENT_DIVERGED",
                   "绑定候选 SEAL %s 与磁盘 SEAL %s 不一致（绑定后被替换？）"
                   % (binding_candidate[:12], disk_seal_sha[:12]))

        # C8 两处写入的参数全部算好并校验，再动盘。
        anchor_rec = build_anchor_record(seal, disk_seal_sha)
        # 写入的字节与 anchor_sha256 的前像必须同源：两者都由 canon_bytes 产生，
        # 不再另做断言（assert 在 python -O 下会被剥离，断言不是校验）。
        line = canon_bytes(anchor_rec) + b"\n"
        term = build_terminal(KIND_COMMITTED, txn_id, ST_AFTER_SEAL,
                              binding_candidate, disk_seal_sha,
                              anchor_line_sha256(anchor_rec),
                              sha256_bytes(on_disk_manifest), None)
        # 终态时间不得早于绑定时间：否则会写下倒序证据，事后判定必然不一致。
        # 这一步必须在写锚定行之前，否则拒绝时锚定行已经落盘。
        if parse_ts(term["written_at_utc"], "终态 written_at_utc") < \
                parse_ts(binding["bound_at_utc"], "候选绑定 bound_at_utc"):
            refuse("REFUSED_STATE_MISMATCH",
                   "终态时间 %s 早于候选绑定时间 %s：本机时钟回退或绑定时间在未来，"
                   "拒绝写入倒序证据" % (term["written_at_utc"], binding["bound_at_utc"]))

        # C9 锚定行：要么没有，要么恰好是"本次外部哈希"的那一行
        #
        # 后者是 commit 中断的续做路径：锚定行已落盘、终态记录还没写。此时不能
        # 简单拒绝（那会让一次崩溃变成必须人工介入的死局），也不能重写锚定行
        # （那会产生两行同一事务）。唯一安全动作是：确认现有行与外部哈希一致，
        # 跳过写入，直接补终态。
        anchors = load_anchor_records(res_fd)
        check_anchor_baseline(anchors)
        seq3 = [rec for rec in anchors if rec["sequence"] == SEQUENCE_REQUIRED]
        if seq3:
            if len(seq3) > 1:
                refuse("REFUSED_INCONSISTENT",
                       "锚定记录含 %d 行 sequence=3，无法判定哪一行有效" % (len(seq3),))
            if seq3[0] != anchor_rec:
                refuse("REFUSED_STATE_MISMATCH",
                       "已有 sequence=3 锚定行与本次外部哈希/磁盘产物不一致，"
                       "不得当作续做处理")
            resumed = True
            back = anchors
            print("[resume   ] 锚定行已存在且与外部哈希一致，只需补写终态")
        else:
            resumed = False
            # C10 写锚定行（append-only，写入前复核锁身份），C11 读回
            append_anchor_line(res_fd, line, lock)
            back = load_anchor_records(res_fd)
            if len(back) != len(anchors) + 1 or back[-1] != anchor_rec:
                refuse("REFUSED_WRITE_VERIFY_MISMATCH",
                       "锚定行写入后读回不符：期望新增 1 行且内容一致")

        # C12 终态 COMMITTED，C13 读回；随后复核锁仍然有效
        append_terminal(res_fd, term, lock)
        terms = load_terminal_records(res_fd)
        hit = [rec for rec in terms if rec["txn_id"] == txn_id]
        if len(hit) != 1 or hit[0]["kind"] != KIND_COMMITTED:
            refuse("REFUSED_WRITE_VERIFY_MISMATCH",
                   "终态记录写入后读回不符：期望恰有 1 条 COMMITTED")

        # C12 锁仍然有效；C13 结论只在全部通过后打印
        lock.verify()
        print("[commit   ] OK")
        print("[txn      ] %s" % (txn_id,))
        print("[seal     ] %s" % (SEAL_REL,))
        print("[sha256   ] %s" % (disk_seal_sha,))
        print("[anchor   ] %s，共 %d 行；终态 COMMITTED 已记录"
              % ("沿用已存在的 1 行（续做）" if resumed else "新增 1 行", len(back)))
        print("[note     ] 本行不构成执行授权；S5_EXECUTION_APPROVED 需另行签发")
        return EXIT_OK
    finally:
        lock.release()
        os.close(res_fd)


def pre_intent_exists_problems(chain, res_fd):
    """freeze 的存在性闸门（P0-1 修复）。

    为什么必须放在写 intent 之前：classify_state() 对"已完成事务"按设计返回
    CLEAN/NONE（CLEAN 只表示没有未结束事务），所以已提交目录会通过 P1 状态
    检查。真正的拦截如果落在 publish_atomic 的 no-replace 上就已太晚——那时
    intent 已经落盘，目录直接转 INCONSISTENT，且工具内没有修复路径。

    因此这里把"已存在任何已承诺产物"提前成拒绝条件：manifest / SEAL / 锚定
    日志任一存在，或终端日志已有 COMMITTED，就拒绝且零写入。no-replace 保留
    为第二道防线，而不是唯一防线。
    """
    problems = []
    for rel, label in ((MANIFEST_REL, "manifest"),
                       (SEAL_REL, "SEAL"),
                       (ANCHOR_REL, "锚定日志")):
        if _rel_kind(chain, rel) is not None:
            problems.append("%s 已存在：%s" % (label, rel))
    for rec in load_terminal_records(res_fd):
        if rec["kind"] == KIND_COMMITTED:
            problems.append("终端日志已有 COMMITTED 记录（txn=%s）"
                            % (rec["txn_id"][:12],))
    return problems


def build_context(chain, prereg_rel, allow_remote_unverified, prereg=None):
    """把 freeze/commit 共用的全部前置事实取齐，任何一项不成立即拒绝。"""
    if prereg is None:
        prereg = load_json_at(chain, prereg_rel, "prereg")
    if prereg is None:
        refuse("REFUSED_PREREG_MISSING", "找不到 prereg：%s" % (prereg_rel,))
    check_prereg(prereg, "freeze")
    verify_seq2_chain(chain)
    remote_notes = check_bindings(chain, prereg, allow_remote_unverified)
    ev_sha, ev, ev_real = check_container_lifecycle(chain)
    inputs = resolve_inputs(chain, prereg_rel)
    tool_sha = sha256_at(chain, TOOL_REL)
    if tool_sha is None:
        refuse("REFUSED_IO", "读不到自身 %s，无法记录工具哈希" % (TOOL_REL,))
    # optional_binaries 只有两个字面量，由本函数生成，不从外部读入，因此不存在
    # 大小写变体或第三态。语义严格限定：ABSENT 表示"按约定检查范围（本机该路径）
    # 未提供"，不表示"已证明该二进制不存在于任何位置"。
    optional = {}
    for key, rel in MANIFEST_OPTIONAL_BINARIES.items():
        optional[key] = "PRESENT" if sha256_at(chain, rel) is not None else "ABSENT"
    return {
        "prereg": prereg,
        "prereg_sha": sha256_at(chain, prereg_rel),
        "inputs": inputs,
        "tool_sha": tool_sha,
        "remote_notes": remote_notes,
        "ev_sha": ev_sha,
        "ev": ev,
        "ev_real": ev_real,
        "gate": lifecycle_gate(ev, ev_sha, ev_real),
        "optional_binaries": optional,
    }


# ---------------------------------------------------------------------------
# 15. freeze（P1–P6）与 abandon（两路径）
# ---------------------------------------------------------------------------

def run_freeze(chain, prereg_rel, allow_remote_unverified):
    probe_platform(need_write=True)

    res_fd = chain.open_dir(RES_DIR)
    lock = DirLock(chain, exclusive=True)
    try:
        lock.acquire()

        # P1 状态必须干净：不允许在残局上叠加新事务
        state = classify_state(chain)
        if state["active_state"] != ST_NONE or state["problems"]:
            refuse("REFUSED_STATE_MISMATCH",
                   "freeze 要求目录状态 CLEAN/NONE，实测 %s/%s %s"
                   % (state["directory"], state["active_state"],
                      "; ".join(state["problems"])))

        # P0 存在性闸门：必须在 append_intent 之前。否则拒绝发生在写入之后，
        # 目录会从 CLEAN 变成 INCONSISTENT（P0-1）。
        existing = pre_intent_exists_problems(chain, res_fd)
        if existing:
            refuse("REFUSED_STATE_MISMATCH",
                   "freeze 前置条件不成立，拒绝且零写入：%s"
                   % "; ".join(existing))

        ctx = build_context(chain, prereg_rel, allow_remote_unverified)
        manifest_bytes = build_manifest_text(collect_manifest(chain, ctx["inputs"])) \
            .encode("utf-8")
        manifest_sha = sha256_bytes(manifest_bytes)
        frozen_at = now_utc()

        # P2 意图先行：此时还没有 manifest 与 SEAL，两个字段记 null
        intent = build_intent("freeze", DIR_CLEAN, frozen_at, None, None, {
            "prereg_sha256": ctx["prereg_sha"],
            "tool_sha256": ctx["tool_sha"],
            "seq2_seal_sha256": SEQ2_SEAL_SHA256,
            "lifecycle_evidence_sha256": ctx["ev_sha"],
        })
        append_intent(res_fd, intent, lock)
        print("[intent   ] %s" % (intent["txn_id"],))

        # P3 manifest 原子发布（no-replace）
        publish_atomic(res_fd, MANIFEST_TMP, MANIFEST_NAME, manifest_bytes, lock)
        print("[manifest ] %s  %s  %d 项"
              % (MANIFEST_NAME, manifest_sha, len(ctx["inputs"])))

        # P4 SEAL 原子发布（no-replace）
        seal = build_seal({
            "frozen_at": frozen_at,
            "prereg_sha": ctx["prereg_sha"],
            "manifest_sha": manifest_sha,
            "manifest_count": len(ctx["inputs"]),
            "tool_sha": ctx["tool_sha"],
            "prev_seal_sha": SEQ2_SEAL_SHA256,
            "gate": ctx["gate"],
            "optional_binaries": ctx["optional_binaries"],
            "remote_notes": ctx["remote_notes"],
            "ev": ctx["ev"],
            "ev_sha": ctx["ev_sha"],
            "ev_real": ctx["ev_real"],
        })
        seal_raw = seal_bytes(seal)
        publish_atomic(res_fd, SEAL_TMP, SEAL_NAME, seal_raw, lock)
        seal_sha = sha256_bytes(seal_raw)

        # P5 读回复核：SEAL 必须能通过一次独立复算
        back = read_at(chain, SEAL_REL, "SEAL")
        if back != seal_raw:
            refuse("REFUSED_WRITE_VERIFY_MISMATCH", "SEAL 读回字节与写出不一致")
        problems = seal_problems(strict_loads(back.decode("utf-8"), "SEAL"), ctx,
                                 manifest_bytes, ctx["tool_sha"], ctx["prereg_sha"])
        if problems:
            refuse("REFUSED_SEAL_UNTRUSTED",
                   "刚写出的 SEAL 未通过复算：%s" % "; ".join(problems))

        # P6 打印外部哈希，然后停下：不写锚定行、不写终态、不宣布已提交
        lock.verify()
        print("[SEAL     ] %s  %s" % (SEAL_NAME, seal_sha))
        print("[state    ] AFTER_SEAL（未锚定）")
        print("[next     ] 请通过独立渠道核对上面 64 位哈希，再用该值执行 commit；"
              "本步骤不构成冻结完成")
        return EXIT_OK
    finally:
        lock.release()
        os.close(res_fd)


def run_bind(chain, txn_id, candidate_seal_sha256):
    """freeze 之后、commit 之前的候选绑定。

    只接受 AFTER_SEAL：此刻磁盘 SEAL 已存在且是唯一候选。写入前当场核对
    "给出的哈希 == 磁盘字节哈希"，写入后读回逐字段比对。commit 会再核一次，
    因此"绑定之后 SEAL 被替换"会在提交时暴露。

    本步骤不写锚定行、不写终态、不构成任何执行授权。
    """
    txn_id = require_param_hex64(txn_id, "--txn-id")
    candidate = require_param_hex64(candidate_seal_sha256,
                                    "--candidate-seal-sha256")
    probe_platform(need_write=True)

    res_fd = chain.open_dir(RES_DIR)
    lock = DirLock(chain, exclusive=True)
    try:
        lock.acquire()
        state = classify_state(chain)
        if state["directory"] == DIR_INCONSISTENT:
            refuse("REFUSED_INCONSISTENT",
                   "目录状态不一致，拒绝绑定候选：%s"
                   % "; ".join(state["problems"]))
        if state["active_state"] != ST_AFTER_SEAL:
            refuse("REFUSED_STATE_MISMATCH",
                   "bind-seal 只接受 %s（实测 %s）"
                   % (ST_AFTER_SEAL, state["active_state"]))
        if state["active_txn"] != txn_id:
            refuse("REFUSED_INTENT_MISMATCH",
                   "实测活动事务 %r 与 --txn-id %s 不一致"
                   % (state["active_txn"], txn_id))

        raw = read_at(chain, SEAL_REL, "SEAL")
        if raw is None:
            refuse("REFUSED_STATE_MISMATCH", "SEAL 不存在，无法绑定候选")
        disk_seal_sha = sha256_bytes(raw)
        if disk_seal_sha != candidate:
            refuse("REFUSED_EXTERNAL_HASH_MISMATCH",
                   "给出的候选 SEAL %s 与磁盘 SEAL %s 不符：绑定一个磁盘上不存在的"
                   "值没有意义，也说明外部记录与目录事实分叉"
                   % (candidate[:12], disk_seal_sha[:12]))

        # 意图若已承诺某个候选值，外部给出的候选必须与之相同。这条检查放在
        # append_binding 之前，使"意图候选 A / 磁盘与外部候选 B"在写入任何字节
        # 之前就被拒绝，而不是先写绑定、再由 classify_state() 报不一致。
        intents = {item["txn_id"]: item for item in load_intent_records(res_fd)}
        intent = intents.get(txn_id)
        if intent is None:
            refuse("REFUSED_INTENT_MISSING", "找不到事务 %s 的意图记录" % (txn_id,))
        intent_candidate = intent["candidate_seal_sha256"]
        if intent_candidate is not None and intent_candidate != candidate:
            refuse("REFUSED_SEAL_INTENT_DIVERGED",
                   "外部给出的候选 SEAL %s 与意图记录的候选值 %s 不符"
                   % (candidate[:12], intent_candidate[:12]))

        rec = {
            "schema": BINDING_SCHEMA,
            "sequence": SEQUENCE_REQUIRED,
            "txn_id": txn_id,
            "candidate_seal_sha256": candidate,
            "bound_at_utc": now_utc(),
        }
        append_binding(res_fd, rec, lock)
        back = [item for item in load_binding_records(res_fd)
                if item["txn_id"] == txn_id]
        if len(back) != 1 or back[0] != rec:
            refuse("REFUSED_WRITE_VERIFY_MISMATCH",
                   "候选绑定写入后读回不符：期望恰有 1 条且逐字段一致")
        lock.verify()
        print("[bind     ] txn=%s" % (txn_id,))
        print("[binding  ] %s  candidate=%s" % (BINDING_NAME, candidate))
        print("[note     ] 仅记录候选值，不写锚定行、不写终态，不构成执行授权")
        return EXIT_OK
    finally:
        lock.release()
        os.close(res_fd)


def finish_prepared_publish(chain, lock, arch_fd, rel_dir, txn_id, manifest_sha,
                            seal_present, anchor_present):
    """续做 link 发布：校验 inode/nlink/内容后删掉临时名，再读回复核。

    .tmp 与 _prepared.json 必须是同一 inode、nlink == 2；内容必须是规范编码且与
    当前 manifest 一致。任何一项不成立就拒绝，而不是"接着往下写"。
    临时名已不存在时（收尾窗口）按 nlink == 1 校验，不再把"两个名字都在"
    当作该阶段的必要条件。
    """
    _require_lock_scope(lock, chain, rel_dir, arch_fd, "续做 _prepared.json 发布")
    require_tmp = _rel_kind(chain, rel_dir + "/" + PREPARED_TMP_NAME) is not None
    problems = _publish_linked_problems(chain, rel_dir, txn_id, manifest_sha,
                                        seal_present, anchor_present,
                                        require_tmp=require_tmp)
    if problems:
        refuse("REFUSED_ARCHIVE_UNSAFE",
               "归档准备状态不合格，拒绝续做：%s" % "; ".join(problems))
    if require_tmp:
        try:
            os.unlink(PREPARED_TMP_NAME, dir_fd=arch_fd)
        except OSError as exc:
            refuse("REFUSED_WRITE_VERIFY_IO", "删除临时名 %s 失败：%s"
                   % (PREPARED_TMP_NAME, exc))
        _fsync_dir(arch_fd, "归档目录")
    back = read_at(chain, rel_dir + "/" + PREPARED_NAME, PREPARED_NAME)
    if back is None:
        refuse("REFUSED_WRITE_VERIFY_IO", "续做后读不到 %s" % (PREPARED_NAME,))
    problems = _publish_linked_problems(chain, rel_dir, txn_id, manifest_sha,
                                        seal_present, anchor_present,
                                        require_tmp=False)
    if problems:
        refuse("REFUSED_WRITE_VERIFY_MISMATCH",
               "续做后复核不通过：%s" % "; ".join(problems))


def resume_prepare_incomplete(chain, lock, arch_fd, rel_dir, txn_id,
                              manifest_sha, has_manifest, seal_present,
                              anchor_present):
    """续做"写了 .tmp 但还没 link"。

    不能用"重新构造期望字节"来比对：_prepared.json 里有 written_at_utc，续做时
    必然与上次不同，字节永远不会相等。正确做法是把残留记录当作记录来校验——
    与状态识别共用 _prepare_incomplete_problems：它必须能通过证据标准解析，
    且 txn_id / prev_state / manifest_sha256 / archived_manifest_rel 与当前事务
    和当前磁盘事实一致；一致则原样 link，不一致则拒绝。
    """
    _require_lock_scope(lock, chain, rel_dir, arch_fd, "续做 _prepared.json 新建")
    problems = _prepare_incomplete_problems(chain, rel_dir, txn_id, manifest_sha,
                                            has_manifest, seal_present,
                                            anchor_present)
    if problems:
        refuse("REFUSED_ARCHIVE_UNSAFE",
               "归档准备状态不合格，拒绝续做：%s" % "; ".join(problems))
    rel_tmp = rel_dir + "/" + PREPARED_TMP_NAME
    raw = read_at(chain, rel_tmp, PREPARED_TMP_NAME)
    if raw is None:
        refuse("REFUSED_ARCHIVE_UNSAFE", "%s 读不到" % (rel_tmp,))
    _publish_link(arch_fd, PREPARED_TMP_NAME, PREPARED_NAME)
    back = read_whole_file(arch_fd, PREPARED_NAME, PREPARED_NAME)
    if back != raw:
        refuse("REFUSED_WRITE_VERIFY_MISMATCH", "link 发布后读回内容不符")
    try:
        os.unlink(PREPARED_TMP_NAME, dir_fd=arch_fd)
    except OSError as exc:
        refuse("REFUSED_WRITE_VERIFY_IO", "删除临时名 %s 失败：%s"
               % (PREPARED_TMP_NAME, exc))
    _fsync_dir(arch_fd, "归档目录")


def run_abandon(chain, prereg_rel, txn_id, allow_remote_unverified):
    txn_id = require_param_hex64(txn_id, "--txn-id")
    probe_platform(need_write=True)

    res_fd = chain.open_dir(RES_DIR)
    lock = DirLock(chain, exclusive=True)
    try:
        lock.acquire()
        state = classify_state(chain)
        active = state["active_state"]
        if state["directory"] == DIR_INCONSISTENT:
            refuse("REFUSED_INCONSISTENT",
                   "目录状态不一致，拒绝放弃：%s" % "; ".join(state["problems"]))
        if active == ST_AFTER_SEAL:
            refuse("REFUSED_ABANDON_FORBIDDEN",
                   "事务已进入 AFTER_SEAL：SEAL 已写出，放弃会抹掉一个可能已被外部"
                   "记录的承诺；须由审核方以书面处置决定处理，本工具不做")
        if active not in (ST_INTENT_ONLY, ST_AFTER_MANIFEST, ST_ABANDON_PREPARE_INCOMPLETE,
                          ST_ABANDON_PUBLISH_LINKED, ST_ABANDON_PREPARED,
                          ST_RESUMABLE_ABANDON):
            refuse("REFUSED_STATE_MISMATCH",
                   "abandon 只接受 INTENT_ONLY / AFTER_MANIFEST 及其续做态，实测 %s"
                   % (active,))
        if state["active_txn"] != txn_id:
            refuse("REFUSED_INTENT_MISMATCH",
                   "实测活动事务 %r 与 --txn-id %s 不一致"
                   % (state["active_txn"], txn_id))
        # 候选已绑定 = 该 SEAL 哈希已被外部确认并留痕。放弃会让一个已对外
        # 确认过的候选值消失，处置级别与 AFTER_SEAL 相同：不在工具内自动执行。
        if any(rec["txn_id"] == txn_id for rec in load_binding_records(res_fd)):
            refuse("REFUSED_ABANDON_FORBIDDEN",
                   "事务 %s 已有候选 SEAL 绑定记录，放弃须由审核方书面处置"
                   % (txn_id[:12],))

        has_manifest = _rel_kind(chain, MANIFEST_REL) == KIND_FILE
        manifest_sha = None
        if has_manifest:
            raw = read_at(chain, MANIFEST_REL, "manifest")
            manifest_sha = None if raw is None else sha256_bytes(raw)
        # 归属已由 classify_state 判给本事务（目录状态非 INCONSISTENT 才会走到这里），
        # 因此这里读到的 SEAL / 锚定行若存在，就是本事务的冲突产物。
        seal_present = _rel_kind(chain, SEAL_REL) == KIND_FILE
        anchor_present = _rel_kind(chain, ANCHOR_REL) == KIND_FILE

        rel_dir = archive_rel(txn_id)
        # 原事务状态只由"有没有 manifest 可归档"决定；续做时沿用已发布证据里的值，
        # 不把 abandon 自己的中间进度写成 prev_state。
        origin = ST_AFTER_MANIFEST if has_manifest else ST_INTENT_ONLY
        if _rel_kind(chain, rel_dir + "/" + PREPARED_NAME) == KIND_FILE:
            existing = parse_prepared_record(chain, rel_dir)
            if existing is None:
                refuse("REFUSED_ARCHIVE_UNSAFE", "%s 存在但读不出来" % (PREPARED_NAME,))
            origin = existing["prev_state"]
        if origin not in ABANDONABLE_PREV_STATES:
            refuse("REFUSED_STATE_MISMATCH",
                   "原事务状态 %r 不在可放弃集合 %s 内"
                   % (origin, sorted(ABANDONABLE_PREV_STATES)))

        # 续做时归档目录已经存在：新建失败按"打开既有目录"继续，
        # 但"已存在"必须来自 REFUSED_ARCHIVE_EXISTS，不能吞掉其他失败。
        try:
            arch_fd = open_archive_txn(chain, txn_id, create=True)
        except Refused as exc:
            if exc.reason != "REFUSED_ARCHIVE_EXISTS":
                raise
            arch_fd = open_archive_txn(chain, txn_id, create=False)
            if arch_fd is None:
                refuse("REFUSED_ARCHIVE_UNSAFE", "归档目录状态不可续做")
        try:
            if active == ST_ABANDON_PREPARED:
                pass  # 证据与 manifest 都已在归档目录，只补终态
            elif active == ST_ABANDON_PUBLISH_LINKED:
                finish_prepared_publish(chain, lock, arch_fd, rel_dir,
                                        txn_id, manifest_sha,
                                        seal_present, anchor_present)
            elif active == ST_ABANDON_PREPARE_INCOMPLETE:
                resume_prepare_incomplete(chain, lock, arch_fd, rel_dir, txn_id,
                                          manifest_sha, has_manifest,
                                          seal_present, anchor_present)
                print("[prepared ] %s/%s（续做）" % (rel_dir, PREPARED_NAME))
            else:
                prepared = build_prepared(
                    txn_id, origin, manifest_sha,
                    ARCHIVED_MANIFEST_NAME if has_manifest else None)
                publish_atomic_scoped(chain, lock, arch_fd, rel_dir,
                                      PREPARED_TMP_NAME, PREPARED_NAME,
                                      canon_bytes(prepared) + b"\n")
                print("[prepared ] %s/%s" % (rel_dir, PREPARED_NAME))

            if has_manifest:
                move_manifest_into_archive(res_fd, arch_fd, manifest_sha, lock)
                print("[archived ] %s → %s/%s"
                      % (MANIFEST_NAME, rel_dir, ARCHIVED_MANIFEST_NAME))
            elif active != ST_ABANDON_PREPARED:
                # 没有 manifest 可归档时，证据发布完就已定稿
                pass
        finally:
            os.close(arch_fd)

        # 终态自带归档绑定：INTENT_ONLY 放弃没有 manifest；AFTER_MANIFEST 放弃
        # 记录被归档那份 manifest 的字节哈希与归档名。
        term = build_terminal(KIND_ABANDONED, txn_id, origin, None, None, None,
                              manifest_sha if has_manifest else None,
                              ARCHIVED_MANIFEST_NAME if has_manifest else None)
        append_terminal(res_fd, term, lock)
        terms = [rec for rec in load_terminal_records(res_fd) if rec["txn_id"] == txn_id]
        if len(terms) != 1 or terms[0]["kind"] != KIND_ABANDONED:
            refuse("REFUSED_WRITE_VERIFY_MISMATCH",
                   "终态记录写入后读回不符：期望恰有 1 条 ABANDONED")
        lock.verify()
        print("[abandon  ] OK txn=%s prev_state=%s" % (txn_id, origin))
        if has_manifest:
            print("[note     ] 未完成事务已归档（manifest 移入归档目录），"
                  "序号 2 未受影响；未生成 SEAL")
        else:
            print("[note     ] 未完成事务仅有意图记录，已归档；"
                  "序号 2 未受影响，未生成 manifest 与 SEAL")
        return EXIT_OK
    finally:
        lock.release()
        os.close(res_fd)


# ---------------------------------------------------------------------------
# 16. status / main
#
# status 只读，不加独占锁（用共享锁），三层分列打印：
#   存在性（presence） ≠ 完整性（integrity） ≠ 事务终态（terminal）
# 退出码：0 通过或无锚定、1 完整性失败（含 INCONSISTENT）、3 无法判定。
# ---------------------------------------------------------------------------

def anchor_integrity_problems(chain, res_fd, anchors, terminals, state):
    probs = []
    committed = [rec for rec in terminals if rec["kind"] == KIND_COMMITTED]
    # 当前只实现"单事务序列 3"的交叉校验。多于一条 COMMITTED 时不能静默跳过
    # 绑定检查，必须显式拒绝，直到多事务校验逻辑写完。
    if len(committed) > 1:
        probs.append("处理日志含 %d 条 COMMITTED 终态：当前仅支持单事务交叉校验，"
                     "拒绝给出判定" % (len(committed),))
    # 锚定日志的 frozen_at_utc 必须非递减（允许相等）。历史已倒序时只报告，
    # 不做任何自动修复；追加路径另在 append_anchor_line() 处拒绝。
    previous_ts = None
    for index, rec in enumerate(anchors, 1):
        current_ts = parse_ts(rec["frozen_at_utc"],
                              "锚定记录第 %d 行 frozen_at_utc" % (index,))
        if previous_ts is not None and current_ts < previous_ts:
            probs.append("第 %d 行：frozen_at_utc 早于前一行，锚定日志时间顺序被破坏"
                         % (index,))
        previous_ts = current_ts
    for index, rec in enumerate(anchors, 1):
        if rec["sequence"] == SEQ_PREV:
            if rec["seal_sha256"] != SEQ2_SEAL_SHA256:
                probs.append("第 %d 行：序号 2 锚定 seal_sha256 与固定基准不符" % (index,))
            if rec["manifest_sha256"] != SEQ2_MANIFEST_SHA256:
                probs.append("第 %d 行：序号 2 锚定 manifest_sha256 与固定基准不符" % (index,))
            continue
        disk_seal = sha256_at(chain, SEAL_REL)
        disk_manifest = sha256_at(chain, MANIFEST_REL)
        reported = set()
        if disk_seal is None:
            probs.append("第 %d 行：锚定行声称已锚定，但 SEAL 文件不存在" % (index,))
            reported.add("seal_sha256")
        elif rec["seal_sha256"] != disk_seal:
            probs.append("第 %d 行：seal_sha256 与磁盘 SEAL 不符" % (index,))
            reported.add("seal_sha256")
        if disk_manifest is None:
            probs.append("第 %d 行：锚定行声称已锚定，但 manifest 不存在" % (index,))
            reported.add("manifest_sha256")
        elif rec["manifest_sha256"] != disk_manifest:
            probs.append("第 %d 行：manifest_sha256 与磁盘 manifest 不符" % (index,))
            reported.add("manifest_sha256")
        # 其余字段不逐项维护子集，而是由磁盘 SEAL 重建整行再比：子集必然漏字段，
        # 漏掉的字段（frozen_at_utc / superseded_sequence / prereg_sha256 /
        # lifecycle_*）就成了可被改写而不被发现的缺口。
        if disk_seal is not None:
            expected, why = _expected_anchor(chain, disk_seal)
            if expected is None:
                probs.append("第 %d 行：%s" % (index, why))
            else:
                for key in sorted(expected):
                    if key in reported or rec[key] == expected[key]:
                        continue
                    probs.append("第 %d 行：%s 与由磁盘 SEAL 重建的预期值不符"
                                 "（%r != %r）" % (index, key, rec[key], expected[key]))
        # AFTER_ANCHOR 是"锚定行已写、终态缺失"的显式可续做状态，本身不算不一致；
        # 其余活动态若已有锚定行却无 COMMITTED 终态，仍按不一致处理。
        if state["active_state"] not in (ST_NONE, ST_AFTER_ANCHOR) \
                and state["last_terminal"] != TS_ANCHORED:
            probs.append("第 %d 行：存在序号 3 锚定行，但处理日志没有 COMMITTED 终态"
                         % (index,))
        if len(committed) == 1:
            if committed[0]["anchor_sha256"] != anchor_line_sha256(rec):
                probs.append("终态记录的 anchor_sha256 与磁盘锚定行前像不符"
                             "（锚定行被改写，或终态指向另一行）")
            if committed[0]["sealed_sha256"] != rec["seal_sha256"]:
                probs.append("终态记录的 sealed_sha256 与锚定行 seal_sha256 不符")
            if committed[0]["candidate_seal_sha256"] != committed[0]["sealed_sha256"]:
                probs.append("终态记录的 candidate_seal_sha256 与 sealed_sha256 不相等")
    return probs


def run_status(chain):
    lock = DirLock(chain, exclusive=False)
    res_fd = chain.open_dir(RES_DIR)
    try:
        lock.acquire()
        state = classify_state(chain)
        anchors = load_anchor_records(res_fd)
        seq3 = [rec for rec in anchors if rec["sequence"] == SEQUENCE_REQUIRED]

        # directory=CLEAN 只表示"没有未结束事务"，不代表"什么都没发生"。
        # 因此把 committed 单列，避免把 CLEAN 读成"目录还是空的"。
        print("[presence ] directory=%s active_txn=%s active_state=%s committed=%s"
              % (state["directory"],
                 (state["active_txn"] or "-")[:12],
                 state["active_state"],
                 "YES" if seq3 else "NO"))
        print("[terminal ] last=%s records=%d"
              % (state["last_terminal"], len(load_terminal_records(res_fd))))
        binds = load_binding_records(res_fd)
        print("[binding  ] 候选绑定 %d 条%s"
              % (len(binds),
                 "" if not binds else "；最后一条 txn=%s candidate=%s…"
                 % (binds[-1]["txn_id"][:12], binds[-1]["candidate_seal_sha256"][:12])))
        print("[anchors  ] 共 %d 行；sequence=3 有 %d 行；文件%s"
              % (len(anchors), len(seq3),
                 {KIND_FILE: "已存在", KIND_SYMLINK: "是符号链接（拒绝）",
                  KIND_OTHER: "类型异常"}.get(_rel_kind(chain, ANCHOR_REL), "不存在")))
        print("[lifecycle] 证据文件%s"
              % {KIND_FILE: "已存在", KIND_SYMLINK: "是符号链接（拒绝）",
                 KIND_OTHER: "类型异常"}.get(_rel_kind(chain, LIFECYCLE_REL), "不存在"))
        # 归属单独成行：产物存在 ≠ 有主。NONE 表示不存在，ORPHAN 表示存在但
        # 没有任何事务能唯一认领，AMBIGUOUS 表示多个未结束事务都可认领。
        print("MANIFEST_OWNER %s" % (state["manifest_owner"],))
        print("SEAL_OWNER %s" % (state["seal_owner"],))
        print("ANCHOR_OWNER %s" % (state["anchor_owner"],))

        probs = list(state["problems"])
        probs.extend(anchor_integrity_problems(chain, res_fd, anchors,
                                               load_terminal_records(res_fd), state))
        # 先无条件报告问题，再谈锚定层：否则"无锚定行 + 目录不一致"会把
        # 真正的原因吞掉，只留一句 NO_ANCHOR_RECORD。
        if probs:
            print("[integrity] FAIL：%d 项不一致" % (len(probs),))
            for item in probs:
                print("            - %s" % (item,))
        elif not anchors:
            print("[integrity] NO_ANCHOR_RECORD：无任何锚定行，「已锚定」没有外部依据")
        else:
            print("[integrity] OK：锚定行与磁盘 SEAL/manifest/工具哈希及序号 2 固定基准一致")

        if state["directory"] == DIR_INCONSISTENT or probs:
            return EXIT_INTEGRITY
        return EXIT_OK
    finally:
        lock.release()
        os.close(res_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="PQB S5 序号 3 冻结工具 v3.3：先 freeze（两步之一），再 commit。")

    # 选项只挂在各子命令上。因此唯一受支持的写法是 `tool <子命令> --root X ...`；
    # `tool --root X status` 不被接受（顶层 parser 没有声明这些选项）。
    # 之所以不挂在顶层：argparse 会让子命令的默认值覆盖父级取值，
    # "写了 --root 却被重置成 ." 这种陷阱不能留给使用者。
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=".", help="工作根目录（默认当前目录）")
    common.add_argument("--prereg", default=PREREG_DEFAULT_REL,
                        help="序号 3 prereg 路径（默认 %s）" % (PREREG_DEFAULT_REL,))
    common.add_argument("--expected-seal-sha256", default=None,
                        help="commit 必填：审核者从独立渠道给出的 SEAL 64 位哈希")
    common.add_argument("--txn-id", default=None,
                        help="commit / bind-seal / abandon 必填：实测活动事务的 txn_id")
    common.add_argument("--allow-remote-unverified", action="store_true",
                        help="允许 DCU 二进制不在本地，记入 degraded_checks")
    common.add_argument("--candidate-seal-sha256", default=None,
                        help="bind-seal 必填：外部渠道确认的候选 SEAL 64 位哈希")
    # 顶层不再声明同名选项：argparse 会让子命令的默认值覆盖父级取值，
    # "写了 --root 却被重置成 ." 这种陷阱不能留给使用者。
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("status", parents=[common], help="只读报告当前状态与完整性")
    sub.add_parser("freeze", parents=[common], help="生成意图、manifest、SEAL，然后停下")
    sub.add_parser("commit", parents=[common],
                   help="凭外部哈希写入锚定行与 COMMITTED 终态")
    sub.add_parser("bind-seal", parents=[common],
                   help="把外部确认的候选 SEAL 哈希绑定到 AFTER_SEAL 事务")
    sub.add_parser("abandon", parents=[common], help="把未完成事务归档并记 ABANDONED")

    args = parser.parse_args(argv)
    chain = None
    try:
        if args.mode in ("commit", "abandon", "bind-seal") and not args.txn_id:
            refuse("REFUSED_TXN_ID_MISSING", "%s 必须显式给出 --txn-id" % (args.mode,))
        if args.mode == "bind-seal" and not args.candidate_seal_sha256:
            refuse("REFUSED_EXTERNAL_HASH_MISSING",
                   "bind-seal 必须给出 --candidate-seal-sha256；"
                   "不接受从磁盘 SEAL 自动读取的候选值")
        if args.mode == "commit" and not args.expected_seal_sha256:
            refuse("REFUSED_EXTERNAL_HASH_MISSING",
                   "commit 必须给出 --expected-seal-sha256；"
                   "不接受从磁盘 SEAL 自动读取的期望值")

        chain = RootChain(args.root)
        if args.mode == "status":
            return run_status(chain)
        if args.mode == "freeze":
            return run_freeze(chain, args.prereg, args.allow_remote_unverified)
        if args.mode == "bind-seal":
            return run_bind(chain, args.txn_id, args.candidate_seal_sha256)
        if args.mode == "commit":
            return run_commit(chain, args.prereg, args.expected_seal_sha256,
                              args.txn_id, args.allow_remote_unverified)
        return run_abandon(chain, args.prereg, args.txn_id,
                           args.allow_remote_unverified)
    except Refused as exc:
        sys.stderr.write("REFUSED %s: %s\n" % (exc.reason, exc.detail))
        return REASON_EXIT.get(exc.reason, EXIT_UNDETERMINED)
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
        sys.stderr.write("UNDETERMINED %s: %s\n" % (type(exc).__name__, exc))
        return EXIT_UNDETERMINED
    except KeyboardInterrupt:
        sys.stderr.write("UNDETERMINED interrupted\n")
        return EXIT_UNDETERMINED
    finally:
        if chain is not None:
            chain.close()


if __name__ == "__main__":
    sys.exit(main())
