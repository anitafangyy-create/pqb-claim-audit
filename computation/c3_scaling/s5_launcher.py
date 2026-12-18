#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_launcher —— 受审启动器（预注册内容校验层）。

职责边界：
  1. 严格读取预注册文件（拒绝重复键、非法常量、非 UTF-8），计算其字节摘要；
  2. 核对冻结状态与执行授权（formal 模式必须 status=FROZEN 且 execution_approved=true）；
  3. 核对平台（含实测设备属性）、源码、二进制与启动器自身的绑定；
  4. 从预注册派生全部扫描参数，缺失即拒绝、不使用默认值；核对预算精确关系；
  5. 拒绝命令行覆盖实验参数（k/m/nbytes/target/salt/n-batches/seg-len/wave/cap）；
  6. 以参数数组启动二进制（不经 shell 拼接），启动前落开始记录、结束后补终态。

明确不做：
  - 不解析"统计判据"部分，不判断结果是否合格；
  - 不写 results/，不生成 manifest/SEAL；
  - 不在源码里反向嵌入预注册摘要（那才构成循环；预注册记录启动器哈希是单向的）。

退出码：0 正常完成；2 参数/预注册内容不合格；3 文件不可读或摘要不符；
        4 子进程失败；7 因 --max-segments 暂停（部分完成，实验未结束）。

版本：s5-launcher/1.1（2026-12-10）
"""

import calendar
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

VERSION = "s5-launcher/1.7"
EXP_PARAM_FLAGS = ("--k", "--m", "--nbytes", "--target", "--salt", "--n-batches",
                   "--seg-len", "--wave", "--cap")
# 冻结参数：全部必须显式出现，缺一即拒绝；不使用任何默认值。
REQUIRED_KEYS = ("k", "m", "nbytes", "target_hex", "salt_hex",
                 "hash_budget", "batches", "hash_remainder", "seg_len", "wave", "cap")
U64MAX = (1 << 64) - 1
EXIT_PARTIAL = 7


class Refuse(Exception):
    def __init__(self, code, tag, detail=""):
        super().__init__("%s %s" % (tag, detail))
        self.code = code
        self.tag = tag
        self.detail = detail


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _no_dups(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError("duplicate key: %s" % k)
        seen[k] = v
    return seen


def _reject_const(x):
    raise ValueError("non-standard JSON constant: %s" % x)


def load_json_strict(path, tag_unreadable, tag_syntax):
    """严格读取：UTF-8、无重复键、无 NaN/Infinity、顶层必须是对象。"""
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        raise Refuse(3, tag_unreadable, "%s: %s" % (path, e.strerror))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refuse(2, tag_syntax, "%s is not valid UTF-8" % path)
    try:
        doc = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_reject_const)
    except ValueError as e:
        raise Refuse(2, tag_syntax, str(e))
    if not isinstance(doc, dict):
        raise Refuse(2, tag_syntax, "%s: top level must be an object" % path)
    return doc, sha256_bytes(raw), len(raw)


def load_prereg(path):
    return load_json_strict(path, "REFUSED_PREREG_UNREADABLE", "REFUSED_PREREG_SYNTAX")


def pick_params(doc):
    """兼容 frozen_params 与 design 两种键名。"""
    for key in ("frozen_params", "design"):
        blk = doc.get(key)
        if isinstance(blk, dict):
            return key, blk
    raise Refuse(2, "REFUSED_PREREG_SHAPE", "neither frozen_params nor design present")


def u64(blk, key, allow_zero=False):
    v = blk.get(key)
    if isinstance(v, bool) or not isinstance(v, int):
        raise Refuse(2, "REFUSED_PREREG_FIELD", "%s must be an integer" % key)
    if v < 0 or v > U64MAX:
        raise Refuse(2, "REFUSED_PREREG_FIELD", "%s out of uint64 range" % key)
    if v == 0 and not allow_zero:
        raise Refuse(2, "REFUSED_PREREG_FIELD", "%s must be positive" % key)
    return v


def derive(blk):
    """从预注册派生扫描参数，并核对预算关系与各字段范围。"""
    for k in REQUIRED_KEYS:
        if k not in blk:
            raise Refuse(2, "REFUSED_PREREG_FIELD", "missing %s（不使用默认值）" % k)
    p = {k: u64(blk, k) for k in ("k", "m", "nbytes", "hash_budget", "batches")}
    p["hash_remainder"] = u64(blk, "hash_remainder", allow_zero=True)  # 零余数合法
    p["seg_len"] = u64(blk, "seg_len")
    p["wave"] = u64(blk, "wave")
    p["cap"] = u64(blk, "cap")
    for k in ("target_hex", "salt_hex"):
        if not isinstance(blk.get(k), str):
            raise Refuse(2, "REFUSED_PREREG_FIELD", "%s must be a string" % k)
        p[k] = blk[k]
    # 与扫描器 CLI 契约一致：k∈[1,256]、m∈[1,256]、nbytes∈[1,8]、cap∈[1,2^24]
    if p["k"] > 256 or p["m"] > 256 or p["nbytes"] > 8:
        raise Refuse(2, "REFUSED_PREREG_FIELD",
                     "k/m/nbytes out of scanner range (k<=256, m<=256, nbytes<=8)")
    if p["nbytes"] * 8 != p["k"]:
        raise Refuse(2, "REFUSED_PREREG_FIELD", "nbytes*8 (%d) != k (%d)" % (p["nbytes"] * 8, p["k"]))
    if len(p["target_hex"]) != 2 * p["nbytes"]:
        raise Refuse(2, "REFUSED_PREREG_FIELD", "target_hex length does not match nbytes")
    if len(p["salt_hex"]) != 44:
        raise Refuse(2, "REFUSED_PREREG_FIELD", "salt_hex must be 22 bytes (44 hex chars)")
    for k in ("target_hex", "salt_hex"):
        if any(c not in "0123456789abcdefABCDEF" for c in p[k]):
            raise Refuse(2, "REFUSED_PREREG_FIELD", "%s has non-hex characters" % k)
        p[k] = p[k].lower()
    # 预算精确关系：hash_budget = batches*m + hash_remainder，且 0 <= remainder < m
    if p["batches"] > U64MAX // p["m"]:
        raise Refuse(2, "REFUSED_PREREG_BUDGET", "batches*m overflows uint64")
    covered = p["batches"] * p["m"]
    if covered + p["hash_remainder"] != p["hash_budget"]:
        raise Refuse(2, "REFUSED_PREREG_BUDGET",
                     "batches*m+remainder=%d != hash_budget=%d" % (covered + p["hash_remainder"], p["hash_budget"]))
    if p["hash_remainder"] >= p["m"]:
        raise Refuse(2, "REFUSED_PREREG_BUDGET", "hash_remainder (%d) must be < m (%d)" % (p["hash_remainder"], p["m"]))
    # 段划分：段长必须为正、为 wave 的整数倍，且不超过总 batch 数
    if p["seg_len"] % p["wave"] != 0:
        raise Refuse(2, "REFUSED_PREREG_SEGMENT", "seg_len must be a multiple of wave")
    if p["seg_len"] > p["batches"]:
        raise Refuse(2, "REFUSED_PREREG_SEGMENT",
                     "seg_len (%d) exceeds batches (%d)" % (p["seg_len"], p["batches"]))
    if p["cap"] > (1 << 24):
        raise Refuse(2, "REFUSED_PREREG_FIELD", "cap out of accepted range")
    return p


def check_gate(doc, mode):
    status = doc.get("status")
    approved = doc.get("execution_approved")
    if mode == "formal":
        if status != "FROZEN":
            raise Refuse(2, "REFUSED_PREREG_NOT_FROZEN", "status=%r" % (status,))
        if approved is not True:
            raise Refuse(2, "REFUSED_PREREG_NOT_APPROVED", "execution_approved=%r" % (approved,))
    else:
        if status not in ("TEST_FIXTURE", "DRAFT_FOR_REVIEW", "FROZEN"):
            raise Refuse(2, "REFUSED_PREREG_STATUS", "unsupported status %r" % (status,))
    return status, approved


def check_pause_allowed(blk, max_segments, mode):
    """--max-segments 只在预注册明确允许分段暂停时可用。"""
    if max_segments is None:
        return
    if mode == "formal":
        if blk.get("segmented_pause_allowed") is not True:
            raise Refuse(2, "REFUSED_PAUSE_NOT_ALLOWED",
                         "prereg.frozen_params.segmented_pause_allowed is not true")


def _hex64(v, tag, what):
    if not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdefABCDEF" for c in v):
        raise Refuse(2, tag, "%s must be a 64-hex digest" % what)
    return v.lower()


def _parse_utc_z(v):
    if not isinstance(v, str) or len(v) != 20 or v[-1] != "Z":
        return None
    try:
        return calendar.timegm(time.strptime(v, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return None


# 与 s5_device_attrs.py 的 ACCEL_TYPES 保持一致；原值仍按原文记录，不改写
ACCEL_DEVICE_TYPES = ("GPU", "HCU")


def reparse_gpu_identity(raw_text):
    """独立复算：不依赖采集器的解析函数，自己从原文抽 (架构, uuid) 列表。

    这样"设备清单确实由所附原文解析得到"才是被核验过的，而不是采信采集器的自述。
    只比对架构与 UUID 两项；枚举顺序与运行时实际设备的对应不在此列。

    加速器类型白名单必须与采集器同一份：实测 DCU/DTK 26.04 把加速器报成
    "Device Type: HCU"（Hygon Compute Unit），只认上游文档里的 "GPU" 会在真机上
    把合法原文解析成空列表，进而在 REFUSED_DEVICE_ATTRS_FROM_RAW 处系统性拒绝。
    """
    out, cur = [], None
    for line in raw_text.splitlines():
        t = line.strip()
        if t.startswith("Agent "):
            if cur and cur[0] in ACCEL_DEVICE_TYPES and cur[1]:
                out.append((cur[1], cur[2]))
            cur = [None, None, None]
            continue
        if cur is None:
            cur = [None, None, None]
        if t.startswith("Device Type:"):
            cur[0] = t.split(":", 1)[1].strip().upper()
        elif t.startswith("Name:"):
            v = t.split(":", 1)[1].strip()
            if re.match(r"^gfx[0-9a-z]+$", v):
                cur[1] = v
        elif t.startswith("Uuid:"):
            cur[2] = t.split(":", 1)[1].strip() or None
    if cur and cur[0] in ACCEL_DEVICE_TYPES and cur[1]:
        out.append((cur[1], cur[2]))
    return out


# ---------------------------------------------------------------- 设备身份（与扫描器同一规则）
DEVICE_IDENTITY_SCHEMA = "s5-device-identity/1"
VIS_KEYS = ("HIP_VISIBLE_DEVICES", "ROCR_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES")


def canon_uuid_hsa(raw):
    """rocminfo 的 "Uuid:" 值 → 小写 hex token（16 位或 32 位，无前缀无分隔符）。

    实测（DCU gfx936 / DTK 26.04，2026-12-14）：rocminfo 给的是
        Uuid:  GPU-0014ba8a64de2921        # "GPU-" + 16 位 hex，没有分组连字符
    这与早期假设的 40 字符 8-4-4-4-12 形式不同，因此两种形式都接受，但只接受这两种：
      - "GPU-" + 16 位 hex（16 位 token）
      - "GPU-" + 8-4-4-4-12 分组共 32 位 hex（32 位 token）
    空值、全零、长度不符、含非 hex 字符、分组位置不对一律返回 None——不猜、不补零、不截断。
    """
    if not isinstance(raw, str):
        return None
    t = raw.strip()
    if not t.startswith("GPU-"):
        return None
    body = t[4:]
    if len(body) == 16:
        tok = body.lower()
    elif len(body) == 36:
        if [body[i] for i in (8, 13, 18, 23)] != ["-", "-", "-", "-"]:
            return None
        tok = body.replace("-", "").lower()
        if len(tok) != 32:
            return None
    else:
        return None
    if any(c not in "0123456789abcdef" for c in tok):
        return None
    if set(tok) == {"0"}:
        return None
    return tok


def canon_uuid_hex(raw):
    """HIP/hipUUID 侧 32 位 hex 文本 → 小写 hex token（与 canon_uuid_hsa 同域）。

    实测：DTK 26.04 的 hipUUID 16 字节装的是 **ASCII 文本** "0014ba8a64de2921"
    （即扫描器打印出 30303134626138613634646532393231），而不是 16 字节二进制 UUID。
    因此这里按两种已知编码归一：
      - 32 位 hex 逐字节解释后，若 16 个字节全是 ASCII 小写 hex 字符 → token = 该 16 字符；
      - 否则 token = 原 32 位 hex（按二进制 UUID 处理）。
    这样 HSA 的 16 位形式与 HIP 的 ASCII 形式能落在同一 token 上比较，而不是靠前缀匹配。
    """
    if not isinstance(raw, str):
        return None
    h = raw.strip()
    if h != h.lower():
        return None                      # HIP 侧 hex 由本程序产生，固定小写；大写不是合法来源
    if len(h) != 32:
        return None
    if any(c not in "0123456789abcdef" for c in h):
        return None
    if set(h) == {"0"}:
        return None
    bs = bytes.fromhex(h)
    if len(bs) == 16 and all(chr(b) in "0123456789abcdef" for b in bs):
        tok = bs.decode("ascii")
        return None if set(tok) == {"0"} else tok
    return h


def scanner_uuid_form(preflight_uuid, token):
    """启动器内部比较用 token（16 或 32 位）→ 扫描器 CLI 接受的 32 位小写 hex。

    两个域不能混用：扫描器 --expect-device-uuid 只接受 32 位小写 hex（di_is_canon32），
    而启动器为了与 rocminfo 的 HSA 值比较，会先把 HIP 的 ASCII 编码折叠成 16 字符 token。
    本函数只做一件转换：把扫描器自报的原值（32 位 hex）取回，并确认它归一后确实等于 token。
    不一致、非小写、长度不符、全零、含非 hex 一律返回 None——不猜、不补零、不重新编码。
    """
    if not isinstance(preflight_uuid, str):
        return None
    u = preflight_uuid.strip()
    if len(u) != 32 or u != u.lower():
        return None
    if any(c not in "0123456789abcdef" for c in u):
        return None
    if set(u) == {"0"}:
        return None
    if canon_uuid_hex(u) != token:
        return None
    return u


def arch_base(arch):
    """架构串 → 基础架构名。

    实测：HIP 的 gcnArchName 在 gfx936 上返回 "gfx936:sramecc+:xnack-"，而 rocminfo 的
    Name 只有 "gfx936"。只按已声明的 ':' 分隔取基础名，不做子串/前缀匹配。
    """
    if not isinstance(arch, str) or not arch:
        return None
    return arch.split(":", 1)[0]


def check_visibility_env(env):
    """formal 只接受"未设置"或精确字符串 "0"；出现重映射即拒绝（否则 device 0 不是第 0 张卡）。"""
    for k in VIS_KEYS:
        v = env.get(k)
        if v is not None and v != "0":
            raise Refuse(2, "REFUSED_VISIBILITY_POLICY",
                         "%s=%r is a remapping; unset it or set exactly \"0\"" % (k, v))
    return {k: env.get(k) for k in VIS_KEYS}


def _child_env():
    env = dict(os.environ)
    return env


def preflight_device(binary, binary_sha, want_arch, want_uuid, mode, timeout=60):
    """运行 <binary> --print-device，核对"本次将被启动的这个二进制"实际看到哪张卡。

    这只是预检，不等于证明扫描进程用了同一张卡——扫描进程自己在首个 kernel 前再查一次并比对。
    """
    try:
        proc = subprocess.run([binary, "--print-device"], capture_output=True, text=True,
                              timeout=timeout, env=_child_env())
    except subprocess.TimeoutExpired:
        raise Refuse(3, "REFUSED_DEVICE_PREFLIGHT_FAILED", "preflight timed out")
    except OSError as e:
        raise Refuse(3, "REFUSED_DEVICE_PREFLIGHT_FAILED", "%s: %s" % (binary, e.strerror))
    if proc.returncode != 0:
        raise Refuse(3, "REFUSED_DEVICE_PREFLIGHT_FAILED",
                     "rc=%d stderr=%r" % (proc.returncode, proc.stderr.strip()[:200]))
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX",
                     "expected exactly one JSON line, got %d" % len(lines))
    try:
        doc = json.loads(lines[0])
    except TypeError:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "not JSON")
    except ValueError as e:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", str(e))
    if not isinstance(doc, dict) or doc.get("schema") != DEVICE_IDENTITY_SCHEMA:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "schema mismatch")
    exe = doc.get("exe_sha256")
    if not isinstance(exe, str) or len(exe) != 64:
        raise Refuse(3, "REFUSED_DEVICE_PREFLIGHT_BINARY", "exe_sha256 missing")
    if exe.lower() != binary_sha.lower():
        raise Refuse(3, "REFUSED_DEVICE_PREFLIGHT_BINARY",
                     "preflight exe=%s expected=%s" % (exe, binary_sha))
    if doc.get("index") != 0:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "index %r != 0" % (doc.get("index"),))
    vis = doc.get("visible_env")
    if not isinstance(vis, dict) or set(vis) != set(VIS_KEYS):
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "visible_env keys")
    # 扫描器用 "-" 表示"未设置"，与 JSON null 不等价，必须先归一
    vis_norm = {k: (None if vis.get(k) in (None, "-") else vis[k]) for k in VIS_KEYS}
    check_visibility_env(vis_norm)
    arch = doc.get("arch")
    uuid = doc.get("uuid")
    if not isinstance(arch, str) or not arch:
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "arch missing")
    if uuid is not None and not isinstance(uuid, str):
        raise Refuse(2, "REFUSED_DEVICE_PREFLIGHT_SYNTAX", "uuid type")
    verify_identity_against_attrs(arch, uuid, want_arch, want_uuid, mode)
    return {"schema": DEVICE_IDENTITY_SCHEMA, "index": 0, "arch": arch,
            "uuid": (uuid.lower() if isinstance(uuid, str) else None),
            "uuid_note": doc.get("uuid_note"),
            "arch_base": arch_base(arch),
            "visible_env": vis_norm,
            "exe_sha256": exe.lower(), "preflight_utc": doc.get("preflight_utc"),
            "correspondence_level": "uuid_exact"}


def verify_identity_against_attrs(arch, uuid, want_arch, want_uuid, mode):
    """采集到的设备与预检看到的设备必须是同一张卡：基础架构相同 + UUID token 相等。

    架构只比 ':' 之前的基础名（HIP 的 gcnArchName 带 sramecc/xnack 后缀，rocminfo 的
    Name 不带）；后缀原样记录，不参与相等判定，也不因此放宽基础名比较。
    """
    got_base, want_base = arch_base(arch), arch_base(want_arch)
    if got_base is None or want_base is None or got_base != want_base:
        raise Refuse(2, "REFUSED_DEVICE_RUNTIME_MISMATCH",
                     "preflight arch=%s attrs arch=%s" % (arch, want_arch))
    if uuid is None:
        raise Refuse(3, "REFUSED_DEVICE_UUID_UNAVAILABLE",
                     "preflight reported no usable uuid")
    got = canon_uuid_hex(uuid)
    if got is None:
        raise Refuse(2, "REFUSED_DEVICE_UUID_FORMAT",
                     "preflight uuid %r is not a usable canonical value" % (uuid,))
    if mode != "formal":
        return
    if want_uuid is None:
        raise Refuse(3, "REFUSED_DEVICE_UUID_UNAVAILABLE",
                     "collected device has no usable uuid; canonical correspondence cannot be established")
    if len(got) != len(want_uuid):
        raise Refuse(2, "REFUSED_DEVICE_RUNTIME_UUID_MISMATCH",
                     "uuid token length differs: preflight %d attrs %d (formats differ)"
                     % (len(got), len(want_uuid)))
    if got != want_uuid:
        raise Refuse(2, "REFUSED_DEVICE_RUNTIME_UUID_MISMATCH",
                     "preflight uuid=%s attrs uuid=%s" % (got, want_uuid))


POLICY_DIGEST_RULE = ("sha256(utf8(json.dumps({'approved': [<64-hex 小写>...], "
                      "'max_attr_age_seconds': <int>}, sort_keys=True, "
                      "separators=(',', ':'), ensure_ascii=True)))，无尾随换行；"
                      "这是有效策略的规范化摘要，不是预注册原文中该块的字节摘要")


def load_device_policy(doc):
    """预注册里的设备证据策略：获准采集器哈希集合与最大证据年龄。

    命令行只能在其中挑选并缩短有效期，不能换采集器、不能延长有效期。
    """
    pol = doc.get("device_policy")
    if not isinstance(pol, dict):
        raise Refuse(2, "REFUSED_DEVICE_POLICY_MISSING",
                     "prereg.device_policy is mandatory in formal mode")
    approved = pol.get("approved_collector_sha256")
    if not isinstance(approved, list) or not approved:
        raise Refuse(2, "REFUSED_DEVICE_POLICY_MISSING",
                     "device_policy.approved_collector_sha256 must be a non-empty list")
    norm = []
    for v in approved:
        if not isinstance(v, str) or len(v) != 64 or \
                any(c not in "0123456789abcdefABCDEF" for c in v):
            raise Refuse(2, "REFUSED_DEVICE_POLICY_MISSING",
                         "approved collector digest %r is not 64-hex" % (v,))
        norm.append(v.lower())
    age = pol.get("max_attr_age_seconds")
    if isinstance(age, bool) or not isinstance(age, int) or not (1 <= age <= U64MAX):
        raise Refuse(2, "REFUSED_DEVICE_POLICY_MISSING",
                     "device_policy.max_attr_age_seconds must be a positive integer")
    digest = hashlib.sha256(json.dumps(
        {"approved": norm, "max_attr_age_seconds": age},
        sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return norm, age, digest


def load_device_attrs(path, expect_collector_sha=None, max_age_seconds=3600):
    """实测设备属性文件（formal 必需）。

    只认受审采集器 s5_device_attrs.py 在目标主机上现场采集的产物：
    采集器身份（须与 --expect-collector-sha256 一致）、采集时间与有效期、
    现场/离线模式、原文摘要，以及"设备清单可由原文独立复算"。
    """
    if not path:
        raise Refuse(2, "REFUSED_PLATFORM_UNVERIFIED",
                     "--device-attrs is mandatory in formal mode (no default arch string)")
    doc, digest, nbytes = load_json_strict(path, "REFUSED_DEVICE_ATTRS_UNREADABLE",
                                           "REFUSED_DEVICE_ATTRS_SYNTAX")
    need = ("schema", "collected_utc", "host", "tool", "tool_output",
            "devices", "selected_index", "offload_arch")
    for k in need:
        if k not in doc:
            raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "device attrs missing %s" % k)
    if doc["schema"] != "s5-device-attrs/1":
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE",
                     "device attrs schema %r != 's5-device-attrs/1'" % (doc["schema"],))
    if not isinstance(doc["tool"], dict) or not doc["tool"].get("name"):
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "device attrs tool block incomplete")
    out = doc["tool_output"]
    if not isinstance(out, dict) or not isinstance(out.get("path"), str) or \
            not isinstance(out.get("sha256"), str) or len(out["sha256"]) != 64:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "device attrs tool_output incomplete")
    devs = doc["devices"]
    if not isinstance(devs, list) or not devs:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "device attrs devices empty")
    idx = doc["selected_index"]
    if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < len(devs)):
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "selected_index out of range")
    if not isinstance(devs[idx], dict) or not isinstance(devs[idx].get("offload_arch"), str):
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE", "selected device has no offload_arch")
    if doc["offload_arch"] != devs[idx]["offload_arch"]:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_INCOMPLETE",
                     "top-level offload_arch disagrees with selected device")
    if doc["host"] != socket.gethostname():
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_HOST",
                     "attrs collected on %r, current host %r" % (doc["host"], socket.gethostname()))
    # 现场 vs 离线：--from-file 只是解析演示，不得当作现场设备证据
    if doc.get("mode") != "on_device":
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_MODE",
                     "mode=%r；formal 只接受 on_device 现场采集" % (doc.get("mode"),))
    # 采集器身份：须被本次调用钉住，且磁盘上的采集器哈希与声明一致
    col = doc.get("collector")
    if not isinstance(col, dict) or not isinstance(col.get("sha256"), str) \
            or len(col["sha256"]) != 64 or not isinstance(col.get("path"), str):
        raise Refuse(2, "REFUSED_COLLECTOR_INCOMPLETE", "collector block missing or malformed")
    if not expect_collector_sha:
        raise Refuse(2, "REFUSED_COLLECTOR_UNPINNED",
                     "--expect-collector-sha256 is mandatory in formal mode")
    if str(expect_collector_sha).lower() != col["sha256"].lower():
        raise Refuse(2, "REFUSED_COLLECTOR_MISMATCH",
                     "pinned=%s attrs=%s" % (expect_collector_sha, col["sha256"]))
    try:
        actual_col = sha256_file(col["path"])
    except OSError as e:
        raise Refuse(3, "REFUSED_COLLECTOR_UNREADABLE", "%s: %s" % (col["path"], e.strerror))
    if actual_col != col["sha256"].lower():
        raise Refuse(3, "REFUSED_COLLECTOR_MISMATCH",
                     "collector file %s sha=%s, attrs claims %s" % (col["path"], actual_col, col["sha256"]))
    # 采集时间：格式、有效期、明显未来时间
    t = _parse_utc_z(doc["collected_utc"])
    if t is None:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_TIME",
                     "collected_utc %r is not YYYY-MM-DDTHH:MM:SSZ" % (doc["collected_utc"],))
    now = time.time()
    if t > now + 300:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_TIME", "collected_utc is in the future")
    if now - t > max_age_seconds:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_STALE",
                     "collected %d s ago, limit %d s" % (int(now - t), max_age_seconds))
    # 单 GPU 约束：rocminfo 顺序与 HIP 可见设备顺序未验证，扫描器固定 device 0
    if len(devs) != 1 or idx != 0:
        raise Refuse(2, "REFUSED_DEVICE_SELECTION",
                     "only single-GPU selected_index=0 is accepted, got devices=%d selected=%d"
                     % (len(devs), idx))
    if doc.get("device_count") not in (None, len(devs)):
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_DEVICES_DISAGREE",
                     "device_count=%r but devices has %d entries" % (doc.get("device_count"), len(devs)))
    # 原文：摘要 + 独立复算设备清单
    try:
        raw_sha = sha256_file(out["path"])
        raw_text = open(out["path"], "r", encoding="utf-8", errors="replace").read()
    except OSError as e:
        raise Refuse(3, "REFUSED_DEVICE_ATTRS_RAW_UNREADABLE", "%s: %s" % (out["path"], e.strerror))
    if raw_sha != out["sha256"].lower():
        raise Refuse(3, "REFUSED_DEVICE_ATTRS_RAW_MISMATCH",
                     "declared=%s actual=%s" % (out["sha256"], raw_sha))
    ident = reparse_gpu_identity(raw_text)
    want_arch = [a for a, _ in ident]
    want_uuid = [u for _, u in ident]
    got_arch = [d.get("offload_arch") for d in devs if isinstance(d, dict)]
    got_uuid = [d.get("uuid") for d in devs if isinstance(d, dict)]
    if got_arch != want_arch:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_FROM_RAW",
                     "arch list %r does not match raw parse %r" % (got_arch, want_arch))
    if got_uuid != want_uuid:
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_UUID_FROM_RAW",
                     "uuid list %r does not match raw parse %r" % (got_uuid, want_uuid))
    canon = canon_uuid_hsa(devs[idx].get("uuid"))
    if canon is None:
        raise Refuse(2, "REFUSED_DEVICE_UUID_FORMAT",
                     "selected device uuid %r is not a usable canonical value; "
                     "formal requires uuid_exact correspondence" % (devs[idx].get("uuid"),))
    doc = dict(doc)
    doc["_uuid_canonical"] = canon
    scope = doc.get("device_identity_scope")
    if scope not in (None, "arch_and_uuid_lists_only"):
        raise Refuse(2, "REFUSED_DEVICE_ATTRS_SCOPE",
                     "device_identity_scope %r is not accepted" % (scope,))
    return doc, digest, nbytes


def check_binding(doc, binary_path, source_path, device_attrs_path, mode, launcher_sha,
                  expect_collector_sha=None, cli_max_attr_age=None):
    """核对平台、源码、二进制与启动器绑定。formal 缺任一要素即拒绝，不跳过。"""
    plat = doc.get("platform")
    bind = doc.get("binding")
    notes = {}
    if mode != "formal":
        notes["binding_mode"] = "synthetic_unbound"
        if isinstance(bind, dict) and bind.get("binary_sha256"):
            actual = sha256_file(binary_path)
            if str(bind["binary_sha256"]).lower() != actual:
                raise Refuse(3, "REFUSED_BINARY_MISMATCH", "prereg=%s actual=%s" % (bind["binary_sha256"], actual))
            notes["binary_sha256"] = actual
        return notes

    # --- 平台 ---
    if not isinstance(plat, dict) or not plat:
        raise Refuse(2, "REFUSED_PLATFORM_BINDING", "prereg.platform missing or empty")
    want_arch = plat.get("offload_arch")
    if not isinstance(want_arch, str) or not want_arch:
        raise Refuse(2, "REFUSED_PLATFORM_BINDING", "prereg.platform.offload_arch missing")
    ec = doc.get("device_evidence_contract")
    rc = ec.get("runtime_correspondence") if isinstance(ec, dict) else None
    level = rc.get("required_level") if isinstance(rc, dict) else None
    if level != "uuid_exact":
        raise Refuse(2, "REFUSED_DEVICE_CORRESPONDENCE_REQUIRED",
                     "device_evidence_contract.runtime_correspondence.required_level "
                     "must be 'uuid_exact' (got %r)" % (level,))
    approved, policy_age, policy_sha = load_device_policy(doc)
    if not expect_collector_sha:
        raise Refuse(2, "REFUSED_COLLECTOR_UNPINNED",
                     "--expect-collector-sha256 is mandatory in formal mode")
    if str(expect_collector_sha).lower() not in approved:
        raise Refuse(2, "REFUSED_COLLECTOR_NOT_APPROVED",
                     "collector %s is not in prereg.device_policy.approved_collector_sha256 %r"
                     % (expect_collector_sha, approved))
    if cli_max_attr_age is not None and cli_max_attr_age > policy_age:
        raise Refuse(2, "REFUSED_ATTR_AGE_INCREASE",
                     "--max-attr-age %d exceeds prereg policy %d" % (cli_max_attr_age, policy_age))
    max_age = policy_age if cli_max_attr_age is None else min(cli_max_attr_age, policy_age)
    attrs, attrs_sha, _ = load_device_attrs(device_attrs_path, expect_collector_sha, max_age)
    actual_arch = attrs["offload_arch"]
    if actual_arch != want_arch:
        raise Refuse(2, "REFUSED_PLATFORM_MISMATCH",
                     "prereg=%r device=%r" % (want_arch, actual_arch))
    notes["offload_arch"] = actual_arch
    notes["device_attrs_sha256"] = attrs_sha
    notes["device_policy_canonical_sha256"] = policy_sha
    notes["device_policy_digest_rule"] = POLICY_DIGEST_RULE
    notes["approved_collector_sha256"] = approved
    notes["policy_max_attr_age_seconds"] = policy_age
    notes["effective_max_attr_age_seconds"] = max_age
    notes["effective_collector_sha256"] = str(expect_collector_sha).lower()
    notes["device_identity_scope"] = attrs.get("device_identity_scope") or "arch_and_uuid_lists_only"
    notes["device_arch"] = attrs["offload_arch"]
    notes["device_uuid"] = attrs["_uuid_canonical"]

    # --- 绑定三件套 ---
    if not isinstance(bind, dict) or not bind:
        raise Refuse(2, "REFUSED_BINARY_BINDING", "prereg.binding missing or empty")
    want_bin = _hex64(bind.get("binary_sha256"), "REFUSED_BINARY_BINDING", "binding.binary_sha256")
    want_src = _hex64(bind.get("source_sha256"), "REFUSED_SOURCE_BINDING", "binding.source_sha256")
    want_lau = _hex64(bind.get("launcher_sha256"), "REFUSED_LAUNCHER_BINDING", "binding.launcher_sha256")

    # 源码必须实际存在并核对（不允许"不提供就跳过"）
    if not source_path:
        raise Refuse(2, "REFUSED_SOURCE_BINDING", "--source is mandatory in formal mode")
    try:
        actual_src = sha256_file(source_path)
    except OSError as e:
        raise Refuse(3, "REFUSED_SOURCE_UNREADABLE", "%s: %s" % (source_path, e.strerror))
    if want_src != actual_src:
        raise Refuse(3, "REFUSED_SOURCE_MISMATCH", "prereg=%s actual=%s" % (want_src, actual_src))

    actual_bin = sha256_file(binary_path)
    if want_bin != actual_bin:
        raise Refuse(3, "REFUSED_BINARY_MISMATCH", "prereg=%s actual=%s" % (want_bin, actual_bin))

    if want_lau != launcher_sha:
        raise Refuse(3, "REFUSED_LAUNCHER_MISMATCH", "prereg=%s actual=%s" % (want_lau, launcher_sha))

    notes["binary_sha256"] = actual_bin
    notes["source_sha256"] = actual_src
    notes["launcher_sha256"] = launcher_sha
    return notes


def build_argv(binary, p, ckpt_dir, prereg_path, prereg_sha, binary_sha, mode, max_segments,
               device_arch=None, scanner_uuid=None):
    """参数数组，不经 shell。实验参数全部来自预注册。

    scanner_uuid 必须是扫描器 CLI 接受的 32 位小写 hex（字节形式），不是启动器内部比较用的
    16/32 位 token；两者的换算由 scanner_uuid_form() 完成，不要在这里再做归一。
    """
    argv = [binary,
            "--k", str(p["k"]), "--m", str(p["m"]), "--nbytes", str(p["nbytes"]),
            "--target", p["target_hex"], "--salt", p["salt_hex"],
            "--n-batches", str(p["batches"]), "--seg-len", str(p["seg_len"]),
            "--wave", str(p["wave"]), "--cap", str(p["cap"]),
            "--ckpt", ckpt_dir]
    if mode == "formal":
        argv += ["--expect-binary-sha256", binary_sha,
                 "--prereg-sha256", prereg_sha, "--prereg-file", prereg_path,
                 "--expect-device-arch", device_arch,
                 "--expect-device-uuid", scanner_uuid]
    else:
        argv += ["--synthetic-unbound"]
    if max_segments is not None:
        argv += ["--max-segments", str(max_segments)]
    return argv


def _fsync_dir(path):
    """目录必须真正 fsync 成功；打开或同步失败一律视为"开始记录未确认持久化"。"""
    d = os.path.dirname(os.path.abspath(path)) or "."
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError as e:
        raise Refuse(3, "REFUSED_RECORD_DURABILITY",
                     "cannot open directory %s: %s" % (d, e.strerror))
    try:
        os.fsync(fd)
    except OSError as e:
        raise Refuse(3, "REFUSED_RECORD_DURABILITY",
                     "cannot fsync directory %s: %s" % (d, e.strerror))
    finally:
        os.close(fd)


def write_record_exclusive(path, rec):
    """启动前写开始记录：O_EXCL，已存在则拒绝（不覆盖旧档案）。

    写入与同步必须都成功：文件 fsync 或目录 fsync 任一失败，都按"开始记录未确认持久化"拒绝，
    调用方因此不会启动子进程。
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        raise Refuse(2, "REFUSED_RECORD_EXISTS", "%s already exists" % path)
    except OSError as e:
        raise Refuse(3, "REFUSED_RECORD_UNWRITABLE", "%s: %s" % (path, e.strerror))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        try:
            os.unlink(path)          # 不留下半条开始记录
        except OSError:
            pass
        raise Refuse(3, "REFUSED_RECORD_DURABILITY",
                     "cannot persist start record %s: %s" % (path, e.strerror))
    _fsync_dir(path)


def write_record_final(path, rec):
    """结束后补终态：写入临时文件、fsync、os.replace 原子替换、再 fsync 目录。"""
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError as e:
        raise Refuse(3, "REFUSED_RECORD_DURABILITY",
                     "cannot persist final record %s: %s" % (path, e.strerror))
    _fsync_dir(path)


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_cli(argv):
    opts = {"mode": "formal", "offload_arch": None, "max_segments": None,
            "record": None, "expect_prereg_sha256": None, "expect_binary_sha256": None,
            "source": None, "device_attrs": None, "expect_collector_sha256": None,
            "max_attr_age": None, "dry_run": False, "selftest": False}
    i = 1
    while i < len(argv):
        a = argv[i]
        name = a[2:] if a.startswith("--") else None
        if name is None:
            raise Refuse(2, "REFUSED_ARGUMENT", "unexpected positional argument: %s" % a)
        if name in ("k", "m", "nbytes", "target", "salt", "n-batches", "seg-len", "wave", "cap"):
            raise Refuse(2, "REFUSED_PARAM_OVERRIDE",
                         "--%s 不允许在启动器命令行覆盖，实验参数只能来自预注册" % name)
        if name == "synthetic-fixture":
            opts["mode"] = "synthetic_fixture"; i += 1; continue
        if name == "dry-run":
            opts["dry_run"] = True; i += 1; continue
        if name == "selftest":
            opts["selftest"] = True; i += 1; continue
        if i + 1 >= len(argv):
            raise Refuse(2, "REFUSED_ARGUMENT", "missing value for --%s" % name)
        v = argv[i + 1]
        if name in ("prereg", "binary", "ckpt", "offload-arch", "max-segments", "record",
                    "expect-prereg-sha256", "expect-binary-sha256", "source", "device-attrs",
                    "expect-collector-sha256", "max-attr-age"):
            opts[name.replace("-", "_")] = v
        else:
            raise Refuse(2, "REFUSED_ARGUMENT", "unknown option --%s" % name)
        i += 2
    return opts


def parse_u64_arg(flag, v):
    """命令行整数：只接受规范十进制，严格与扫描器的 uint64 范围一致，不抛未处理异常。"""
    if not isinstance(v, str) or v == "" or any(c not in "0123456789" for c in v):
        raise Refuse(2, "REFUSED_ARGUMENT", "%s must be a decimal integer, got %r" % (flag, v))
    if len(v) > 1 and v[0] == "0":
        raise Refuse(2, "REFUSED_ARGUMENT", "%s has a leading zero" % flag)
    n = int(v)
    if n < 1 or n > U64MAX:
        raise Refuse(2, "REFUSED_ARGUMENT", "%s out of uint64 range" % flag)
    return n


def run(opts):
    if not opts.get("prereg") or not opts.get("binary") or not opts.get("ckpt"):
        raise Refuse(2, "REFUSED_ARGUMENT", "--prereg/--binary/--ckpt are required")
    launcher_sha = sha256_file(os.path.abspath(__file__))
    doc, prereg_sha, prereg_len = load_prereg(opts["prereg"])
    if opts["expect_prereg_sha256"]:
        if str(opts["expect_prereg_sha256"]).lower() != prereg_sha:
            raise Refuse(3, "REFUSED_PREREG_MISMATCH",
                         "declared=%s computed=%s" % (opts["expect_prereg_sha256"], prereg_sha))
    elif opts["mode"] == "formal":
        raise Refuse(2, "REFUSED_PREREG_DIGEST_REQUIRED", "--expect-prereg-sha256 is mandatory")
    status, approved = check_gate(doc, opts["mode"])
    key, blk = pick_params(doc)
    p = derive(blk)
    max_seg = None if opts["max_segments"] is None else parse_u64_arg("--max-segments", str(opts["max_segments"]))
    check_pause_allowed(blk, max_seg, opts["mode"])
    if opts["expect_binary_sha256"]:
        actual = sha256_file(opts["binary"])
        if str(opts["expect_binary_sha256"]).lower() != actual:
            raise Refuse(3, "REFUSED_BINARY_MISMATCH",
                         "declared=%s actual=%s" % (opts["expect_binary_sha256"], actual))
    cli_age = None if opts.get("max_attr_age") is None else \
        parse_u64_arg("--max-attr-age", str(opts["max_attr_age"]))
    notes = check_binding(doc, opts["binary"], opts.get("source"),
                          opts.get("device_attrs"), opts["mode"], launcher_sha,
                          opts.get("expect_collector_sha256"), cli_age)
    binary_sha = notes.get("binary_sha256") or sha256_file(opts["binary"])
    dev_runtime = None
    # 传给扫描器的必须是 32 位字节 hex，不能透传比较域 token（16 位 ASCII 折叠后扫描器会拒绝）。
    scanner_uuid = notes.get("device_uuid")
    if opts["mode"] == "formal":
        # 预检：本次将被启动的这个二进制看到的第 0 张卡，必须与采集到的设备严格一致。
        dev_runtime = preflight_device(opts["binary"], binary_sha,
                                       notes["device_arch"], notes["device_uuid"], "formal")
        notes["correspondence_level"] = dev_runtime["correspondence_level"]
        scanner_uuid = scanner_uuid_form(dev_runtime.get("uuid"), notes["device_uuid"])
        if scanner_uuid is None:
            raise Refuse(2, "REFUSED_DEVICE_UUID_SCANNER_FORM",
                         "preflight uuid %r cannot be expressed in the scanner's 32-hex form "
                         "for token %r" % (dev_runtime.get("uuid"), notes["device_uuid"]))
        notes["device_uuid_scanner_form"] = scanner_uuid
    argv = build_argv(opts["binary"], p, opts["ckpt"], opts["prereg"], prereg_sha,
                      binary_sha, opts["mode"], max_seg,
                      notes.get("device_arch"), scanner_uuid)
    rec = {
        "launcher_version": VERSION,
        "launcher_sha256": launcher_sha,
        "launcher_path": os.path.abspath(__file__),
        "mode": opts["mode"],
        "binding_notes": notes,
        "host": socket.gethostname(),
        "cwd": os.getcwd(),
        "prereg_path": os.path.abspath(opts["prereg"]),
        "prereg_sha256": prereg_sha,
        "prereg_bytes": prereg_len,
        "prereg_status": status,
        "execution_approved": approved,
        "params_source": key,
        "params": p,
        "binary_path": os.path.abspath(opts["binary"]),
        "binary_sha256": binary_sha,
        "argv": argv,
        "max_segments": max_seg,
        "device_runtime": dev_runtime,
        "device_correspondence": ({
            "required_level": "uuid_exact",
            "achieved_level": dev_runtime["correspondence_level"] if dev_runtime else None,
            "scope_note": "uuid_exact 表示采集设备与预检设备 UUID 相同；"
                          "扫描进程在首个 kernel 前另做一次同样的核对",
        } if opts["mode"] == "formal" else None),
        "segmented_pause_allowed": blk.get("segmented_pause_allowed"),
        "record_stage": "STARTED",
        "started_utc": utc(),
        "exit_code": None,
        "status": "STARTED",
    }
    if opts["mode"] == "formal" and not opts.get("record"):
        raise Refuse(2, "REFUSED_RECORD_REQUIRED", "--record is mandatory in formal mode")
    if opts["mode"] == "formal" and not opts.get("expect_collector_sha256"):
        raise Refuse(2, "REFUSED_COLLECTOR_UNPINNED",
                     "--expect-collector-sha256 is mandatory in formal mode")
    if opts.get("record"):
        write_record_exclusive(opts["record"], rec)
    if opts["dry_run"]:
        rec["dry_run"] = True
        rec["status"] = "DRY_RUN"
        rec["record_stage"] = "FINAL"
        if opts.get("record"):
            write_record_final(opts["record"], rec)
        print(json.dumps({"dry_run": True, "argv": argv, "params": p}, ensure_ascii=False))
        return 0
    try:
        proc = subprocess.run(argv, capture_output=False)
    except OSError as e:
        # 启动前的执行权限/解释器缺失等错误：必须落终态，不能留 STARTED 抛 traceback
        rec["exit_code"] = None
        rec["finished_utc"] = utc()
        rec["record_stage"] = "FINAL"
        rec["status"] = "LAUNCH_FAILED"
        rec["launch_error"] = {"errno": getattr(e, "errno", None), "strerror": e.strerror}
        if opts.get("record"):
            write_record_final(opts["record"], rec)
        raise Refuse(4, "REFUSED_LAUNCH_FAILED", "%s: %s" % (argv[0], e.strerror))
    rec["exit_code"] = proc.returncode
    rec["finished_utc"] = utc()
    rec["record_stage"] = "FINAL"
    if proc.returncode == 0:
        rec["status"] = "COMPLETED"
    elif proc.returncode == 6 and max_seg is not None:
        rec["status"] = "PARTIAL_PAUSED"
        rec["note"] = ("child stopped after --max-segments committed segments; "
                       "experiment NOT finished, resume with the same prereg/params/checkpoint")
    else:
        rec["status"] = "FAILED"
    if opts.get("record"):
        write_record_final(opts["record"], rec)
    if rec["status"] == "PARTIAL_PAUSED":
        print("PARTIAL_PAUSED exit=6 max_segments=%d record=%s" % (max_seg, opts.get("record")), file=sys.stderr)
        return EXIT_PARTIAL
    if proc.returncode != 0:
        raise Refuse(4, "REFUSED_CHILD_FAILED", "child exit=%d" % proc.returncode)
    return 0


# ------------------------------------------------------------------ selftest
def _selftest():
    import copy
    _colpath = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                           "s5_device_attrs.py"))
    _colsha = sha256_file(_colpath)
    base = {"status": "FROZEN", "execution_approved": True,
            "device_evidence_contract": {"runtime_correspondence": {"required_level": "uuid_exact"}},
            "device_policy": {"approved_collector_sha256": [_colsha],
                              "max_attr_age_seconds": 3600},
            "frozen_params": {"k": 8, "m": 4, "nbytes": 1, "target_hex": "00",
                              "salt_hex": "50514243533542323830000000000000000000000000",
                              "hash_budget": 1020, "batches": 255, "hash_remainder": 0,
                              "seg_len": 64, "wave": 64, "cap": 64,
                              "segmented_pause_allowed": True},
            "platform": {"offload_arch": "gfx936"},
            "binding": {"binary_sha256": "0" * 64, "source_sha256": "1" * 64,
                        "launcher_sha256": "2" * 64}}
    n = [0]
    fail = [0]

    def ck(cond, msg):
        n[0] += 1
        if not cond:
            fail[0] += 1
            print("  FAIL %s" % msg)

    def expect(tag, fn, code, want=None):
        """want 给出时必须命中具体拒绝标签，避免"被后面的门顺手拦下"也算通过。"""
        n[0] += 1
        try:
            fn()
        except Refuse as e:
            if e.code != code or not e.tag.startswith("REFUSED_") or \
                    (want is not None and e.tag != want):
                fail[0] += 1
                print("  FAIL %s: got %s/%s" % (tag, e.code, e.tag))
            return
        fail[0] += 1
        print("  FAIL %s: no refusal" % tag)

    with tempfile.TemporaryDirectory() as td:
        pth = os.path.join(td, "prereg.json")
        with open(pth, "w", encoding="utf-8") as f:
            json.dump(base, f)
        doc, sha, ln = load_prereg(pth)
        ck(sha == sha256_file(pth), "digest matches file")
        key, blk = pick_params(doc)
        ck(key == "frozen_params", "params block picked")
        p = derive(blk)
        ck(p["cap"] == 64 and p["seg_len"] == 64 and p["wave"] == 64, "cap/seg_len/wave derived")
        ck(p["batches"] * p["m"] + p["hash_remainder"] == p["hash_budget"], "budget relation")
        ck(p["hash_remainder"] == 0, "zero remainder accepted")

        dup = os.path.join(td, "dup.json")
        open(dup, "w").write('{"status":"FROZEN","status":"FROZEN"}')
        expect("duplicate key", lambda: load_prereg(dup), 2)

        nanp = os.path.join(td, "nan.json")
        open(nanp, "w").write('{"status":NaN}')
        expect("NaN constant", lambda: load_prereg(nanp), 2)

        def mutate(mut, name):
            d = copy.deepcopy(base)
            mut(d)
            fp = os.path.join(td, name + ".json")
            json.dump(d, open(fp, "w"))
            return load_prereg(fp)[0]

        expect("draft refused", lambda: check_gate(
            mutate(lambda d: d.update(status="DRAFT_FOR_REVIEW", execution_approved=False), "draft"), "formal"), 2)
        expect("not approved refused", lambda: check_gate(
            mutate(lambda d: d.update(execution_approved=False), "noappr"), "formal"), 2)

        def _bud(d):
            d["frozen_params"]["batches"] = 254
        expect("budget mismatch", lambda: derive(pick_params(mutate(_bud, "budget"))[1]), 2)

        def _rem(d):
            d["frozen_params"]["hash_remainder"] = 4
            d["frozen_params"]["hash_budget"] = 255 * 4 + 4
        expect("remainder too large", lambda: derive(pick_params(mutate(_rem, "rem"))[1]), 2)

        for fld in ("wave", "cap", "seg_len"):
            def _miss(d, f=fld):
                d["frozen_params"].pop(f)
            expect("missing %s refused (no default)" % fld,
                   lambda m=_miss: derive(pick_params(mutate(m, "miss_" + fld))[1]), 2)

        def _segwave(d):
            d["frozen_params"]["seg_len"] = 63
        expect("seg_len not multiple of wave", lambda: derive(pick_params(mutate(_segwave, "segwave"))[1]), 2)

        def _segtotal(d):
            d["frozen_params"]["seg_len"] = 4096
            d["frozen_params"]["wave"] = 4096
        expect("seg_len beyond batches", lambda: derive(pick_params(mutate(_segtotal, "segtotal"))[1]), 2)

        attrs = os.path.join(td, "attrs.json")
        raw = os.path.join(td, "rocminfo.txt")
        raw_txt = ("Agent 1\n  Name: AMD\n  Device Type: CPU\n"
                   "Agent 2\n  Name: gfx936\n  Device Type: GPU\n  Uuid: GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44\n")
        open(raw, "w").write(raw_txt)
        raw_sha = sha256_file(raw)
        colpath, colsha = _colpath, _colsha
        now_z = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        def attrs_doc(**over):
            d = {"schema": "s5-device-attrs/1", "mode": "on_device", "collected_utc": now_z,
                 "host": socket.gethostname(),
                 "collector": {"version": "s5-device-attrs/1.0", "path": colpath, "sha256": colsha},
                 "tool": {"name": "rocminfo", "version": "stub", "command": "rocminfo"},
                 "tool_output": {"path": raw, "sha256": raw_sha},
                 "devices": [{"index": 0, "offload_arch": "gfx936", "name": "gfx936",
                              "uuid": "GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44"}],
                 "selected_index": 0, "offload_arch": "gfx936", "device_count": 1,
                 "device_identity_scope": "arch_and_uuid_lists_only"}
            d.update(over)
            return d

        def write_attrs(name, doc):
            fp = os.path.join(td, name)
            json.dump(doc, open(fp, "w"))
            return fp

        write_attrs("attrs.json", attrs_doc())
        srcf = os.path.join(td, "src.cu")
        open(srcf, "w").write("// src\n")
        binf = os.path.join(td, "bin")
        # 桩：--print-device 输出一行身份 JSON（exe_sha256 自算），其余参数写标记后退出
        _stub = (
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--print-device\" ]; then\n"
            "  S=$(shasum -a 256 \"$0\" | cut -d' ' -f1)\n"
            "  J=\"{\\\"schema\\\":\\\"s5-device-identity/1\\\",\\\"index\\\":0,\\\"arch\\\":\\\"gfx936\\\","
            "\\\"uuid\\\":\\\"3f2a9c110d4b4e6a9f102b7c5d8e1a44\\\",\\\"uuid_note\\\":\\\"\\\","
            "\\\"visible_env\\\":{\\\"HIP_VISIBLE_DEVICES\\\":\\\"-\\\",\\\"ROCR_VISIBLE_DEVICES\\\":\\\"-\\\","
            "\\\"CUDA_VISIBLE_DEVICES\\\":\\\"-\\\"},\\\"exe_sha256\\\":\\\"$S\\\","
            "\\\"preflight_utc\\\":\\\"2026-12-13T00:00:00Z\\\"}\"\n"
            "  printf '%s\\n' \"$J\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n")
        open(binf, "w").write(_stub)
        os.chmod(binf, 0o755)
        srcsha = sha256_file(srcf)
        binsha = sha256_file(binf)
        laus = sha256_file(os.path.abspath(__file__))

        def good(d):
            d["binding"] = {"binary_sha256": binsha, "source_sha256": srcsha, "launcher_sha256": laus}

        d_ok = mutate(good, "bind_ok")
        notes = check_binding(d_ok, binf, srcf, attrs, "formal", laus, colsha)
        ck(notes.get("binary_sha256") == binsha and notes.get("source_sha256") == srcsha, "full binding accepted")
        ck(notes.get("device_attrs_sha256") == sha256_file(attrs), "device attrs digested")
        rule = json.dumps({"approved": [_colsha.lower()], "max_attr_age_seconds": 3600},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        ck(notes.get("device_policy_canonical_sha256") ==
           hashlib.sha256(rule.encode("utf-8")).hexdigest(),
           "policy digest follows the canonical rule")
        ck(notes.get("device_policy_canonical_sha256") !=
           hashlib.sha256(json.dumps(base["device_policy"], sort_keys=False,
                                     ensure_ascii=True).encode("utf-8")).hexdigest(),
           "policy digest is not the raw block digest")
        ck("规范化摘要" in notes.get("device_policy_digest_rule", ""),
           "record states the digest is canonicalised")

        expect("empty platform refused",
               lambda: check_binding(mutate(lambda d: d.update(platform={}), "plat_empty"),
                                     binf, srcf, attrs, "formal", laus, colsha), 2)
        expect("empty binding refused",
               lambda: check_binding(mutate(lambda d: d.update(binding={}), "bind_empty"),
                                     binf, srcf, attrs, "formal", laus, colsha), 2)
        expect("binding without launcher refused",
               lambda: check_binding(mutate(lambda d: d["binding"].pop("launcher_sha256"), "bind_nolau"),
                                     binf, srcf, attrs, "formal", laus, colsha), 2)
        expect("binding without source refused",
               lambda: check_binding(mutate(lambda d: d["binding"].pop("source_sha256"), "bind_nosrc"),
                                     binf, srcf, attrs, "formal", laus, colsha), 2)
        expect("source path mandatory",
               lambda: check_binding(d_ok, binf, None, attrs, "formal", laus, colsha), 2)
        expect("source mismatch",
               lambda: check_binding(mutate(lambda d: d["binding"].update(source_sha256="9" * 64), "src_bad"),
                                     binf, srcf, attrs, "formal", laus, colsha), 3)
        expect("launcher mismatch",
               lambda: check_binding(mutate(lambda d: d["binding"].update(launcher_sha256="9" * 64), "lau_bad"),
                                     binf, srcf, attrs, "formal", laus, colsha), 3)
        expect("device attrs missing",
               lambda: check_binding(d_ok, binf, srcf, None, "formal", laus, colsha), 2)
        attrs2 = write_attrs("attrs2.json", attrs_doc(offload_arch="gfx90a"))
        expect("arch mismatch",
               lambda: check_binding(d_ok, binf, srcf, attrs2, "formal", laus, colsha), 2)
        # 设备属性必须是受审采集器的现场产物：缺字段、主机不符、原文摘要不符都要拒绝
        partial = os.path.join(td, "attrs_partial.json")
        json.dump({"offload_arch": "gfx936"}, open(partial, "w"))
        expect("attrs without collector fields",
               lambda: check_binding(d_ok, binf, srcf, partial, "formal", laus, colsha), 2)
        hostbad = write_attrs("attrs_host.json", attrs_doc(host="another-host"))
        expect("attrs from another host",
               lambda: check_binding(d_ok, binf, srcf, hostbad, "formal", laus, colsha), 2)
        rawbad = write_attrs("attrs_raw.json", attrs_doc(
            tool_output={"path": raw, "sha256": "0" * 64}))
        expect("raw tool output digest mismatch",
               lambda: check_binding(d_ok, binf, srcf, rawbad, "formal", laus, colsha), 3)
        # 离线解析不算现场证据
        offl = write_attrs("attrs_offline.json", attrs_doc(mode="offline_from_file"))
        expect("offline collector output refused",
               lambda: check_binding(d_ok, binf, srcf, offl, "formal", laus, colsha), 2)
        # 采集器身份与获准哈希
        nocol = write_attrs("attrs_nocol.json", {k: v for k, v in attrs_doc().items()
                                                 if k != "collector"})
        expect("collector block missing",
               lambda: check_binding(d_ok, binf, srcf, nocol, "formal", laus, colsha), 2)
        expect("collector hash not pinned",
               lambda: check_binding(d_ok, binf, srcf, attrs, "formal", laus, None), 2)
        expect("collector hash mismatch",
               lambda: check_binding(d_ok, binf, srcf, attrs, "formal", laus, "a" * 64), 2)
        # 时间格式与有效期
        badtime = write_attrs("attrs_badtime.json", attrs_doc(collected_utc="not-a-date"))
        expect("collected_utc not ISO-8601 Z",
               lambda: check_binding(d_ok, binf, srcf, badtime, "formal", laus, colsha), 2)
        stale = write_attrs("attrs_stale.json", attrs_doc(
            collected_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 7200))))
        expect("collected_utc beyond validity window",
               lambda: check_binding(d_ok, binf, srcf, stale, "formal", laus, colsha), 2)
        expect("max-attr-age above policy refused",
               lambda: check_binding(d_ok, binf, srcf, stale, "formal", laus, colsha, 10000), 2)
        ck(check_binding(d_ok, binf, srcf, attrs, "formal", laus, colsha, 600)
           .get("effective_max_attr_age_seconds") == 600,
           "shorter --max-attr-age accepted and recorded")
        # 单 GPU / 选定设备必须是扫描设备（device 0）
        twodev = write_attrs("attrs_twodev.json", attrs_doc(
            devices=[{"index": 0, "offload_arch": "gfx936"}, {"index": 1, "offload_arch": "gfx936"}],
            selected_index=1, device_count=2, offload_arch="gfx936"))
        expect("non-scanning device selected",
               lambda: check_binding(d_ok, binf, srcf, twodev, "formal", laus, colsha), 2)
        # 设备清单必须能由原文独立复算
        forname = write_attrs("attrs_notfromraw.json", attrs_doc(
            devices=[{"index": 0, "offload_arch": "gfx90a"}], offload_arch="gfx90a"))
        expect("devices cannot be reproduced from raw",
               lambda: check_binding(d_ok, binf, srcf, forname, "formal", laus, colsha), 2)
        cntbad = write_attrs("attrs_cnt.json", attrs_doc(device_count=4))
        expect("device_count disagrees with devices",
               lambda: check_binding(d_ok, binf, srcf, cntbad, "formal", laus, colsha), 2)
        # 策略来自预注册，命令行只能匹配
        nopolicy = mutate(lambda d: d.pop("device_policy"), "nopolicy")
        expect("missing device_policy refused",
               lambda: check_binding(nopolicy, binf, srcf, attrs, "formal", laus, colsha), 2)
        otherpol = mutate(lambda d: d["device_policy"].update(
            approved_collector_sha256=["b" * 64]), "otherpol")
        expect("collector not in approved list refused",
               lambda: check_binding(otherpol, binf, srcf, attrs, "formal", laus, colsha), 2)
        uuidbad = write_attrs("attrs_uuid.json", attrs_doc(
            devices=[{"index": 0, "offload_arch": "gfx936", "uuid": "GPU-ffff"}]))
        expect("uuid not reproducible from raw refused",
               lambda: check_binding(d_ok, binf, srcf, uuidbad, "formal", laus, colsha), 2)
        scopebad = write_attrs("attrs_scope.json",
                               attrs_doc(device_identity_scope="device_identity_verified"))
        expect("overclaimed identity scope refused",
               lambda: check_binding(d_ok, binf, srcf, scopebad, "formal", laus, colsha), 2)

        # 参数范围与扫描器 CLI 一致
        expect("k>256 refused", lambda: derive(pick_params(mutate(
            lambda d: d["frozen_params"].update(k=257, nbytes=257), "kbad"))[1]), 2)
        expect("nbytes>8 refused", lambda: derive(pick_params(mutate(
            lambda d: d["frozen_params"].update(nbytes=9), "nbbad"))[1]), 2)
        expect("m>256 refused", lambda: derive(pick_params(mutate(
            lambda d: d["frozen_params"].update(m=257), "mbad"))[1]), 2)

        # --max-segments 严格整数与 uint64 上界，非法输入不得抛未处理异常
        for bad in ("abc", "-1", "", "1.5", "18446744073709551616", "007"):
            expect("max-segments %r refused" % bad,
                   lambda b=bad: parse_u64_arg("--max-segments", b), 2)
        ck(parse_u64_arg("--max-segments", "18446744073709551615") == U64MAX, "max-segments uint64 max accepted")

        # 目录无法 fsync 时，必须在启动前拒绝
        badparent = os.path.join(td, "not_a_dir")
        open(badparent, "w").write("x")
        expect("record dir invalid refuses before launch",
               lambda: write_record_exclusive(os.path.join(badparent, "rec.json"), {"a": 1}), 3)
        # 注入 fsync 失败：目录存在但同步报错，同样必须拒绝（REFUSED_RECORD_DURABILITY）
        real_fsync = os.fsync

        def _boom(fd):
            raise OSError(5, "Injected I/O error")

        recf = os.path.join(td, "rec_inject.json")
        os.fsync = _boom
        try:
            try:
                write_record_exclusive(recf, {"a": 1})
                ck(False, "injected fsync failure refused")
            except Refuse as e:
                ck(e.code == 3 and e.tag == "REFUSED_RECORD_DURABILITY",
                   "injected fsync failure -> REFUSED_RECORD_DURABILITY")
        finally:
            os.fsync = real_fsync

        # 子进程无法启动：预检通过、真正启动时抛 OSError → LAUNCH_FAILED 终态 + 返回 4
        # （预检本身失败属 REFUSED_DEVICE_PREFLIGHT_FAILED，是另一条路径，另有断言）
        pf2 = os.path.join(td, "prereg_launch_fail.json")
        json.dump(d_ok, open(pf2, "w"))
        recp2 = os.path.join(td, "rec_launch_fail.json")
        _real_run = subprocess.run

        def _launch_boom(argv, *a, **kw):
            if isinstance(argv, list) and "--print-device" in argv:
                return _real_run(argv, *a, **kw)
            raise OSError(13, "Permission denied")

        subprocess.run = _launch_boom
        try:
            try:
                run({"mode": "formal", "offload_arch": None, "max_segments": None,
                     "record": recp2, "expect_prereg_sha256": sha256_file(pf2),
                     "expect_binary_sha256": None, "source": srcf, "device_attrs": attrs,
                     "expect_collector_sha256": colsha, "max_attr_age": None,
                     "dry_run": False, "prereg": pf2, "binary": binf,
                     "ckpt": os.path.join(td, "ck")})
                ck(False, "launch failure surfaced as Refuse")
            except Refuse as e:
                ck(e.code == 4 and e.tag == "REFUSED_LAUNCH_FAILED",
                   "launch failure rc=4 REFUSED_LAUNCH_FAILED")
        finally:
            subprocess.run = _real_run
        d_r = json.load(open(recp2))
        ck(d_r["status"] == "LAUNCH_FAILED" and d_r["record_stage"] == "FINAL",
           "launch failure leaves a FINAL LAUNCH_FAILED record")
        ck("launch_error" in d_r and d_r["finished_utc"], "launch failure records reason and time")

        expect("pause not allowed",
               lambda: check_pause_allowed(dict(p, **{}), 2, "formal") if False else
               check_pause_allowed({k: v for k, v in base["frozen_params"].items()
                                    if k != "segmented_pause_allowed"}, 2, "formal"), 2)
        ck(check_pause_allowed(base["frozen_params"], 2, "formal") is None, "pause allowed passes")

        # --- 设备身份规范化：空/全零/截断/未知格式一律不可用，不做前缀放宽
        U32 = "3f2a9c110d4b4e6a9f102b7c5d8e1a44"
        ck(canon_uuid_hsa("GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44") == U32,
           "hsa uuid canonicalised")
        ck(canon_uuid_hex(U32) == U32, "bare hex uuid canonicalised")
        ck(canon_uuid_hsa(U32) is None, "bare hex is not accepted as rocminfo form")
        ck(canon_uuid_hex(U32.upper()) is None, "uppercase hip hex rejected")
        for bad, why in [("", "empty"), ("0" * 32, "all zero"), (U32[:-1], "truncated"),
                         (U32 + "0", "too long"), ("GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a4", "short gpu form"),
                         ("UUID-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44", "unknown prefix"),
                         ("3g2a9c110d4b4e6a9f102b7c5d8e1a44", "non hex"),
                         ("GPU-3f2a9c110d4b4e6a9f102b7c5d8e1a44", "missing dashes in gpu form")]:
            ck(canon_uuid_hsa(bad) is None, "%s uuid rejected" % why)

        # --- 真实设备实测格式（DCU gfx936 / DTK 26.04，2026-12-14）
        # rocminfo: Uuid: GPU-0014ba8a64de2921（16 位 hex，无分组）
        # HIP hipUUID: 16 字节 ASCII "0014ba8a64de2921" → 打印为 303031...3231
        REAL_HSA, REAL_HIP = "GPU-0014ba8a64de2921", "30303134626138613634646532393231"
        ck(canon_uuid_hsa(REAL_HSA) == "0014ba8a64de2921", "real 16-hex hsa uuid accepted")
        ck(canon_uuid_hex(REAL_HIP) == "0014ba8a64de2921", "real ascii-encoded hip uuid decoded")
        ck(canon_uuid_hsa(REAL_HSA) == canon_uuid_hex(REAL_HIP),
           "real device both sides land on one token (uuid_exact comparable)")
        ck(canon_uuid_hsa("GPU-0014ba8a64de292") is None, "truncated hsa uuid rejected")
        ck(canon_uuid_hsa("GPU-0014ba8a64de29210") is None, "over-long hsa uuid rejected")
        ck(canon_uuid_hsa("GPU-0000000000000000") is None, "all-zero 16-hex hsa uuid rejected")
        ck(canon_uuid_hex("30" * 16) is None, "'0000...' ascii-decoded all-zero rejected")
        # 真实值：二进制 UUID 形式与 ASCII 形式的 token 长度不同，必须在比对前就判出来
        ck(canon_uuid_hex("3f2a9c110d4b4e6a9f102b7c5d8e1a44") == "3f2a9c110d4b4e6a9f102b7c5d8e1a44",
           "binary-form hip uuid kept as 32-hex token")
        ck(arch_base("gfx936:sramecc+:xnack-") == "gfx936", "arch feature suffix stripped")
        ck(arch_base("gfx936") == "gfx936", "bare arch unchanged")
        ck(arch_base("") is None, "empty arch has no base")
        verify_identity_against_attrs("gfx936:sramecc+:xnack-", REAL_HIP,
                                      "gfx936", "0014ba8a64de2921", "formal")
        ck(True, "real-format identity accepted in formal")
        expect("arch base mismatch refused",
               lambda: verify_identity_against_attrs("gfx940", REAL_HIP,
                                                    "gfx936", "0014ba8a64de2921", "formal"),
               2, "REFUSED_DEVICE_RUNTIME_MISMATCH")
        expect("uuid token mismatch refused",
               lambda: verify_identity_against_attrs("gfx936:sramecc+:xnack-", REAL_HIP,
                                                    "gfx936", "0014ba8a64de2922", "formal"),
               2, "REFUSED_DEVICE_RUNTIME_UUID_MISMATCH")
        expect("uuid token length mismatch refused",
               lambda: verify_identity_against_attrs("gfx936", REAL_HIP, "gfx936",
                                                    U32, "formal"),
               2, "REFUSED_DEVICE_RUNTIME_UUID_MISMATCH")

        # --- 可见性规则：未设置或精确 "0"，其余一律拒绝
        ck(check_visibility_env({}) is not None, "unset visibility accepted")
        ck(check_visibility_env({"HIP_VISIBLE_DEVICES": "0"}) is not None, 'exact "0" accepted')
        expect("visibility remap refused",
               lambda: check_visibility_env({"HIP_VISIBLE_DEVICES": "1"}), 2, "REFUSED_VISIBILITY_POLICY")
        expect("visibility multi refused",
               lambda: check_visibility_env({"CUDA_VISIBLE_DEVICES": "0,1"}), 2, "REFUSED_VISIBILITY_POLICY")
        expect("visibility empty string refused",
               lambda: check_visibility_env({"ROCR_VISIBLE_DEVICES": ""}), 2, "REFUSED_VISIBILITY_POLICY")

        def mkstub(name, arch="gfx936", uuid=U32, vis=None, rc=0, exe_sha=None, nlines=1):
            fp = os.path.join(td, name)
            v = vis if vis is not None else {"HIP_VISIBLE_DEVICES": "-",
                                             "ROCR_VISIBLE_DEVICES": "-",
                                             "CUDA_VISIBLE_DEVICES": "-"}
            src = ("#!/usr/bin/env python3\n"
                   "import hashlib,json,os,sys\n"
                   "if len(sys.argv)==2 and sys.argv[1]==\"--print-device\":\n"
                   "    if %d: sys.exit(%d)\n"
                   "    d={'schema':'s5-device-identity/1','index':0,'arch':%r,'uuid':%r,"
                   "'uuid_note':'','visible_env':%r,'exe_sha256':%r or "
                   "hashlib.sha256(open(os.path.abspath(__file__),'rb').read()).hexdigest(),"
                   "'preflight_utc':'2026-12-13T00:00:00Z'}\n"
                   "    for _ in range(%d): print(json.dumps(d))\n"
                   "    sys.exit(0)\n"
                   "sys.exit(0)\n") % (rc, rc, arch, uuid, v, exe_sha, nlines)
            open(fp, "w").write(src)
            os.chmod(fp, 0o755)
            return fp

        st_ok = mkstub("stub_ok.py")
        pr = preflight_device(st_ok, sha256_file(st_ok), "gfx936", U32, "formal")
        ck(pr["correspondence_level"] == "uuid_exact" and pr["uuid"] == U32,
           "preflight accepts matching device")
        expect("preflight no output refused",
               lambda: preflight_device(mkstub("stub_empty.py", nlines=0),
                                        sha256_file(os.path.join(td, "stub_empty.py")),
                                        "gfx936", U32, "formal"), 2,
               "REFUSED_DEVICE_PREFLIGHT_SYNTAX")
        st_badbin = mkstub("stub_exe.py", exe_sha="0" * 64)
        expect("preflight exe digest mismatch refused",
               lambda: preflight_device(st_badbin, sha256_file(st_badbin), "gfx936", U32, "formal"),
               3, "REFUSED_DEVICE_PREFLIGHT_BINARY")
        st_uuid = mkstub("stub_uuid.py", uuid="ff" * 16)
        expect("preflight uuid mismatch refused",
               lambda: preflight_device(st_uuid, sha256_file(st_uuid), "gfx936", U32, "formal"),
               2, "REFUSED_DEVICE_RUNTIME_UUID_MISMATCH")
        st_arch = mkstub("stub_arch.py", arch="gfx90a")
        expect("preflight arch mismatch refused",
               lambda: preflight_device(st_arch, sha256_file(st_arch), "gfx936", U32, "formal"),
               2, "REFUSED_DEVICE_RUNTIME_MISMATCH")
        st_vis = mkstub("stub_vis.py", vis={"HIP_VISIBLE_DEVICES": "1",
                                            "ROCR_VISIBLE_DEVICES": "-",
                                            "CUDA_VISIBLE_DEVICES": "-"})
        expect("preflight visibility remap refused",
               lambda: preflight_device(st_vis, sha256_file(st_vis), "gfx936", U32, "formal"),
               2, "REFUSED_VISIBILITY_POLICY")
        st_rc = mkstub("stub_rc.py", rc=3)
        expect("preflight child failure refused",
               lambda: preflight_device(st_rc, sha256_file(st_rc), "gfx936", U32, "formal"),
               3, "REFUSED_DEVICE_PREFLIGHT_FAILED")
        st_nouuid = mkstub("stub_nouuid.py", uuid=None)
        expect("preflight without uuid refused",
               lambda: preflight_device(st_nouuid, sha256_file(st_nouuid), "gfx936", U32, "formal"),
               3, "REFUSED_DEVICE_UUID_UNAVAILABLE")

        expect("cli override", lambda: parse_cli(["prog", "--k", "40"]), 2)
        expect("unknown flag", lambda: parse_cli(["prog", "--bogus", "1"]), 2)

        argv = build_argv("/bin/echo", p, td, pth, sha, "0" * 64, "synthetic_fixture", 2)
        ck(argv[0] == "/bin/echo" and argv[argv.index("--k") + 1] == "8", "argv carries prereg k")
        ck("--max-segments" in argv and argv[-1] == "2", "max-segments appended")
        ck("--synthetic-unbound" in argv, "fixture mode marks binding")
        argv_f = build_argv("/bin/echo", p, td, pth, sha, binsha, "formal", None)
        ck("--prereg-file" in argv_f and "--expect-binary-sha256" in argv_f, "formal argv carries binding")

        # 加速器类型白名单必须与采集器一致：真机 DCU 报 HCU，只认 GPU 会系统性拒绝
        hcu_raw = ("Agent 2\n  Name: gfx936\n  Device Type: HCU\n"
                   "  Uuid: GPU-0014ba8a64de2921\n")
        ck(reparse_gpu_identity(hcu_raw) == [("gfx936", "GPU-0014ba8a64de2921")],
           "HCU accelerator accepted by the independent reparse")
        cpu_raw = "Agent 1\n  Name: gfx936\n  Device Type: CPU\n  Uuid: GPU-0014ba8a64de2921\n"
        ck(reparse_gpu_identity(cpu_raw) == [], "CPU agent still excluded by the independent reparse")
        two_raw = ("Agent 2\n  Name: gfx936\n  Device Type: HCU\n  Uuid: GPU-0014ba8a64de2921\n"
                   "Agent 3\n  Name: gfx90a\n  Device Type: GPU\n  Uuid: GPU-00000000000000bb\n")
        ck(len(reparse_gpu_identity(two_raw)) == 2, "mixed HCU+GPU agents both collected")

        # UUID 双域：扫描器 --expect-device-uuid 只收 32 位字节 hex，比较域 token 可能是 16 位
        ascii_hi = "0014ba8a64de2921"                     # 真机 HIP ASCII 文本
        ascii_hi_hex = ascii_hi.encode("ascii").hex()     # 30303134626138613634646532393231
        ck(canon_uuid_hex(ascii_hi_hex) == ascii_hi, "hip ascii uuid folds to 16-hex token")
        ck(canon_uuid_hsa("GPU-" + ascii_hi) == ascii_hi, "hsa uuid parses to the same token")
        ck(scanner_uuid_form(ascii_hi_hex, ascii_hi) == ascii_hi_hex,
           "scanner form keeps 32 hex for a 16 token")
        ck(scanner_uuid_form(ascii_hi, ascii_hi) is None,
           "16-hex token is not a valid scanner form")
        bin_uuid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        ck(canon_uuid_hex(bin_uuid) == bin_uuid, "binary uuid stays a 32 token")
        ck(scanner_uuid_form(bin_uuid, bin_uuid) == bin_uuid,
           "scanner form keeps 32 hex for a 32 token")
        ck(scanner_uuid_form(bin_uuid, ascii_hi) is None, "token mismatch refused")
        ck(scanner_uuid_form(bin_uuid.upper(), bin_uuid) is None, "uppercase scanner form refused")
        ck(scanner_uuid_form("0" * 32, "0" * 32) is None, "all-zero scanner form refused")
        argv_f2 = build_argv("/bin/echo", p, td, pth, sha, binsha, "formal", None,
                             "gfx936", ascii_hi_hex)
        ck(argv_f2[argv_f2.index("--expect-device-uuid") + 1] == ascii_hi_hex,
           "formal argv carries the 32-hex scanner form")

        recp = os.path.join(td, "rec.json")
        write_record_exclusive(recp, {"record_stage": "STARTED"})
        ck(os.path.exists(recp), "start record written before child")
        expect("record exists refused", lambda: write_record_exclusive(recp, {"x": 1}), 2)
        write_record_final(recp, {"record_stage": "FINAL", "status": "COMPLETED"})
        ck(json.load(open(recp))["record_stage"] == "FINAL", "final record replaced atomically")

    print("[selftest] checks=%d failed=%d" % (n[0], fail[0]))
    return 0 if fail[0] == 0 else 1


def main(argv):
    try:
        opts = parse_cli(argv)
        if opts["selftest"]:
            return _selftest()
        return run(opts)
    except Refuse as e:
        sys.stderr.write("%s %s\n" % (e.tag, e.detail))
        return e.code


if __name__ == "__main__":
    sys.exit(main(sys.argv))