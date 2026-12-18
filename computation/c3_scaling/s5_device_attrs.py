#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_device_attrs —— 受审设备属性采集器。

目的：让"平台 = gfx936"这句话有来源。启动器只比较架构字符串，无法证明该字符串
来自本次实际使用的设备；本采集器在目标机器上现场查询，保存查询工具、工具版本、
原始输出全文与摘要、主机名、采集时间、设备清单与选定索引。

产物 schema：s5-device-attrs/1，字段被 s5_launcher.py 的 formal 模式强制要求。

用法：
  python3 s5_device_attrs.py --out results/s5_device_attrs.json --raw results/rocminfo_raw.txt
  python3 s5_device_attrs.py --from-file sample.txt --out /tmp/a.json --raw /tmp/r.txt   # 离线解析
  python3 s5_device_attrs.py --selftest

注意：本文件只做采集与解析，不做任何绑定判断；也未在真实 DCU 上运行过（待测）。
"""

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

VERSION = "s5-device-attrs/1.3"
SCHEMA = "s5-device-attrs/1"


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_rocminfo(text):
    r"""从 rocminfo 文本里抽 GPU agent。

    只依赖三种行：`Agent N`、`Name:`（架构串，如 gfx936）、`Device Type:`。
    `Name:` 在 agent 内可出现多次（CPU agent 有品牌名），因此按 agent 分块后
    取"Device Type 为 GPU"的块，并优先选形如 gfx\d+ 的 Name。
    """
    agents = []
    cur = None
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        m = re.match(r"^\s*Agent\s+(\d+)\s*$", line)
        if m:
            if cur is not None:
                agents.append(cur)
            cur = {"agent_index": int(m.group(1)), "name": None, "marketing": None,
                   "device_type": None, "uuid": None}
            continue
        if cur is None:
            continue
        m = re.match(r"^\s*(Name|Marketing Name|Device Type|Uuid):\s*(.*?)\s*$", line)
        if m:
            k, v = m.group(1), m.group(2)
            if k == "Name":
                # 同块里可能先出现品牌名，再出现 gfx 架构串；保留 gfx 优先
                if cur["name"] is None or re.match(r"^gfx[0-9a-f]+$", v):
                    if not (cur["name"] and re.match(r"^gfx[0-9a-f]+$", cur["name"] or "")):
                        cur["name"] = v
            elif k == "Marketing Name":
                cur["marketing"] = v
            elif k == "Device Type":
                cur["device_type"] = v
            elif k == "Uuid":
                cur["uuid"] = v
    if cur is not None:
        agents.append(cur)
    # 实测（DCU gfx936 / DTK 26.04，2026-12-14）：rocminfo 把加速器报成 "Device Type: HCU"
    #（Hygon Compute Unit），不是 ROCm 上游文档里的 "GPU"。两类都按加速器 agent 收，
    # 但原始 device_type 原样保留在产物里，不做改写，便于审计分辨来源。
    ACCEL_TYPES = ("GPU", "HCU")
    gpus = [a for a in agents if (a.get("device_type") or "").upper() in ACCEL_TYPES]
    for i, a in enumerate(gpus):
        a["index"] = i
        # 与启动器同一字段名：name 是 rocminfo 原词，offload_arch 是启动器与预注册用的键
        a["offload_arch"] = a.get("name")
    return gpus


def build_doc(raw_text, raw_path, tool_name, tool_path, tool_version, command,
              selected_index, collector_path, mode):
    gpus = parse_rocminfo(raw_text)
    if not gpus:
        raise SystemExit("REFUSED_NO_GPU_AGENT: rocminfo 输出里没有 GPU/HCU 加速器 agent")
    if not (0 <= selected_index < len(gpus)):
        raise SystemExit("REFUSED_DEVICE_INDEX: 选定索引 %d 超出 GPU 数量 %d"
                         % (selected_index, len(gpus)))
    sel = gpus[selected_index]
    arch = sel.get("name") or ""
    if not re.match(r"^gfx[0-9a-f]+$", arch):
        raise SystemExit("REFUSED_ARCH_UNPARSED: 选定的 GPU agent 没有 gfx 架构串")
    notes = {
        "on_device": "由受审采集器在目标主机上现场执行查询工具产出；原始输出全文另存，摘要见 tool_output",
        "offline_from_file": ("离线解析模式：原文来自 --from-file，未在本机执行查询工具；"
                              "不构成现场设备证据，启动器 formal 路径拒收"),
    }
    return {
        "schema": SCHEMA,
        "mode": mode,
        "collector": {"version": VERSION, "path": collector_path,
                      "sha256": sha256_file(collector_path)},
        "collected_utc": utc(),
        "host": socket.gethostname(),
        "tool": {"name": tool_name, "path": tool_path, "version": tool_version,
                 "command": command},
        "tool_output": {"path": os.path.abspath(raw_path),
                        "sha256": sha256_bytes(raw_text.encode("utf-8")),
                        "bytes": len(raw_text.encode("utf-8"))},
        "devices": gpus,
        "selected_index": selected_index,
        "offload_arch": arch,
        "device_count": len(gpus),
        "accelerator_types_accepted": ["GPU", "HCU"],
        "device_identity_scope": "arch_and_uuid_lists_only",
        "identity_note": ("本文件只证明设备架构串与 UUID 与所附原文一致；"
                          "不证明 rocminfo 枚举顺序等于 HIP 可见设备顺序，也不证明扫描器实际使用了该设备"),
        "enumeration_note": ("rocminfo 的枚举顺序与 HIP 可见设备顺序的对应关系尚未验证；"
                             "当前仅接受单 GPU（selected_index=0）"),
        "note": notes[mode],
    }


def _selftest():
    sample = """ROCk module is loaded
=====================
HSA System Attributes
=====================
Runtime Version:         1.14

==========
HSA Agents
==========
*******
Agent 1
*******
  Name:                    AMD EPYC 7B13
  Uuid:                    CPU-XX
  Marketing Name:          AMD EPYC 7B13
  Device Type:             CPU

*******
Agent 2
*******
  Name:                    gfx936
  Uuid:                    GPU-00000000-0000-0000-0000-aaaa
  Marketing Name:          AMD Instinct K100
  Device Type:             GPU

*******
Agent 3
*******
  Name:                    gfx90a
  Uuid:                    GPU-00000000-0000-0000-0000-bbbb
  Marketing Name:          AMD Instinct MI250X
  Device Type:             GPU
"""
    n = f = 0

    def ck(c, msg):
        nonlocal n, f
        n += 1
        if not c:
            f += 1
            print("  FAIL %s" % msg)

    gpus = parse_rocminfo(sample)
    ck(len(gpus) == 2, "two GPU agents parsed (CPU agent excluded)")
    ck(gpus[0]["name"] == "gfx936", "first GPU arch gfx936")
    ck(gpus[1]["name"] == "gfx90a", "second GPU arch gfx90a")
    ck(gpus[0]["marketing"] == "AMD Instinct K100", "marketing name kept")
    ck(gpus[0]["uuid"].startswith("GPU-"), "uuid kept")
    ck(gpus[0]["index"] == 0 and gpus[1]["index"] == 1, "indices renumbered from 0")
    ck(gpus[0].get("offload_arch") == "gfx936", "each device carries offload_arch (launcher key)")
    ck(gpus[1].get("offload_arch") == "gfx90a", "second device offload_arch")
    with tempfile.TemporaryDirectory() as td:
        rawp = os.path.join(td, "raw.txt")
        open(rawp, "w").write(sample)
        d_on = build_doc(sample, rawp, "rocminfo", "rocminfo", "stub", "rocminfo", 0,
                         os.path.abspath(__file__), "on_device")
        ck(d_on["mode"] == "on_device", "mode recorded for on-device collection")
        ck(d_on["device_count"] == 2 and len(d_on["devices"]) == 2, "device_count matches devices")
        ck(d_on["offload_arch"] == d_on["devices"][0]["offload_arch"],
           "top-level offload_arch equals selected device")
        ck("现场" in d_on["note"], "on-device note says it was collected on the host")
        d_off = build_doc(sample, rawp, "rocminfo", "rocminfo", "from-file", "rocminfo", 0,
                          os.path.abspath(__file__), "offline_from_file")
        ck("离线" in d_off["note"], "offline note marks it as not on-device evidence")
        ck(d_on.get("device_identity_scope") == "arch_and_uuid_lists_only",
           "identity scope states arch+uuid lists only")
        ck("不证明扫描器实际使用了该设备" in d_on.get("identity_note", ""),
           "identity note denies runtime device correspondence")
        try:
            main(["prog", "--from-file", rawp, "--out", os.path.join(td, "a.json"),
                  "--raw", os.path.join(td, "r.txt"), "--device", "1"])
            ck(False, "non-zero device refused without --allow-nonzero-device")
        except SystemExit as e:
            ck("REFUSED_DEVICE_NOT_ZERO" in str(e), "non-zero device refused with explicit code")
        # 无值开关放在命令行最后：不得被当成"缺参数"
        rc = main(["prog", "--from-file", rawp, "--out", os.path.join(td, "b.json"),
                   "--raw", os.path.join(td, "r2.txt"), "--device", "1",
                   "--allow-nonzero-device"])
        ck(rc == 0, "trailing --allow-nonzero-device is parsed as a flag")
        ck(json.load(open(os.path.join(td, "b.json")))["selected_index"] == 1,
           "explicit opt-in keeps selected_index=1")

    # 真实设备形态：DCU 把加速器报成 Device Type: HCU，Uuid 为 GPU- 后接 16 位 hex 无分组
    real = """*******
Agent 9
*******
  Name:                    gfx936
  Uuid:                    GPU-0014ba8a64de2921
  Marketing Name:          Hygon DCU
  Device Type:             HCU
"""
    rg = parse_rocminfo(real)
    ck(len(rg) == 1, "HCU accelerator agent accepted")
    ck(rg[0]["device_type"] == "HCU", "raw device_type preserved as HCU (not rewritten)")
    ck(rg[0]["name"] == "gfx936" and rg[0]["offload_arch"] == "gfx936", "HCU arch parsed")
    ck(rg[0]["uuid"] == "GPU-0014ba8a64de2921", "16-hex uuid kept verbatim")
    ck(parse_rocminfo(real.replace("HCU", "CPU")) == [], "CPU agent still excluded")
    print("[selftest] checks=%d failed=%d" % (n, f))
    return 0 if f == 0 else 1


def main(argv):
    args = argv[1:]
    if "--selftest" in args:
        return _selftest()
    out = raw_path = from_file = None
    device = 0
    tool = "rocminfo"
    tool_path = None
    allow_nonzero = False
    i = 0
    while i < len(args):
        a = args[i]
        # 无值开关必须先判定，否则放在命令行最后会被误当成"缺参数"
        if a == "--allow-nonzero-device":
            allow_nonzero = True
            i += 1
            continue
        if i + 1 >= len(args):
            raise SystemExit("missing value for %s" % a)
        v = args[i + 1]
        if a == "--out":
            out = v
        elif a == "--raw":
            raw_path = v
        elif a == "--from-file":
            from_file = v
        elif a == "--device":
            device = int(v)
        elif a == "--tool":
            tool = v
        elif a == "--tool-path":
            tool_path = v
        else:
            raise SystemExit("unknown option %s" % a)
        i += 2
    if not out or not raw_path:
        raise SystemExit("--out and --raw are required")
    if device != 0 and not allow_nonzero:
        raise SystemExit("REFUSED_DEVICE_NOT_ZERO: rocminfo 枚举顺序与 HIP 可见设备顺序尚未验证，"
                         "当前只接受 selected_index=0；如仅用于实验解析，可加 --allow-nonzero-device")

    command = "%s" % (tool_path or tool)
    if from_file:
        raw_text = open(from_file, encoding="utf-8", errors="replace").read()
        tool_version = "from-file"
    else:
        exe = tool_path or tool
        try:
            ver = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
        except OSError:
            ver = "unknown"
        r = subprocess.run([exe], capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("REFUSED_TOOL_FAILED: %s rc=%d" % (exe, r.returncode))
        raw_text = r.stdout
        # rocminfo --version 首行带 ANSI 颜色码（实测 "\x1b[37mC-3000 hycu module is loaded\x1b[0m"），
        # 逐字写进产物会让审计端看到转义字节；只剥颜色码，其余原文不动。
        ver_clean = re.sub(r"\x1b\[[0-9;]*m", "", ver)
        tool_version = ver_clean.splitlines()[0].strip() if ver_clean.strip() else "unknown"

    os.makedirs(os.path.dirname(os.path.abspath(raw_path)) or ".", exist_ok=True)
    with open(raw_path, "w", encoding="utf-8") as f:
        f.write(raw_text)
        f.flush()
        os.fsync(f.fileno())

    mode = "offline_from_file" if from_file else "on_device"
    doc = build_doc(raw_text, raw_path, tool, tool_path or tool, tool_version, command,
                    device, os.path.abspath(__file__), mode)
    os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    print("mode=%s offload_arch=%s devices=%d selected=%d host=%s out=%s"
          % (doc["mode"], doc["offload_arch"], len(doc["devices"]),
             doc["selected_index"], doc["host"], out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))