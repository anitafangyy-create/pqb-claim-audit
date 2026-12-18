#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""采集器 → 启动器 的设备证据集成测试（本机，不需要 DCU）。

与 launcher_gate_probe.py 的区别：这里的设备属性文件全部由采集器
s5_device_attrs.py 真实跑出来（现场模式用桩 rocminfo 可执行文件），
不再手工拼 JSON —— 用于证明两端字段契约一致，而不是夹具与实现分叉。

每个负向用例都从"完整可通过"的夹具出发，只改一个条件，并断言：
具体拒绝标签、退出码、桩二进制未被执行、运行档案未被创建。
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
C3 = os.path.dirname(HERE)
COLLECTOR = os.path.join(C3, "s5_device_attrs.py")
LAUNCHER = os.path.join(C3, "s5_launcher.py")

N = [0]
FAIL = [0]


def ck(cond, msg, extra=""):
    N[0] += 1
    if cond:
        print("  ok   %s" % msg)
    else:
        FAIL[0] += 1
        print("  FAIL %s %s" % (msg, extra))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


RAW_ONE_GPU = """ROCk module is loaded
=====================
HSA System Attributes
=====================
Runtime Version:         1.14
Agent 1
  Name:                    AMD EPYC 7K62 48-Core Processor
  Uuid:                    CPU-XX
  Device Type:             CPU
Agent 2
  Name:                    gfx936
  Uuid:                    GPU-6f2a1c9d-1b2e-4c3d-8a9f-0e1d2c3b4a59
  Marketing Name:          Device 66a1
  Device Type:             GPU
"""

RAW_TWO_GPU = RAW_ONE_GPU + """Agent 3
  Name:                    gfx936
  Uuid:                    GPU-77aa4c10-2d3f-4e5a-9b0c-1d2e3f405162
  Device Type:             GPU
"""


class Env(object):
    """一次完整可通过的夹具：预注册 + 桩二进制 + 采集器现场产物。"""

    def __init__(self, td, raw_text=RAW_ONE_GPU):
        self.td = td
        self.raw_text = raw_text
        self.fake_tool = os.path.join(td, "rocminfo_stub.sh")
        with open(self.fake_tool, "w") as f:
            f.write("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'stub-rocminfo 1.0'; "
                    "exit 0; fi\ncat <<'EOF'\n%sEOF\n" % raw_text)
        os.chmod(self.fake_tool, 0o755)

        self.raw = os.path.join(td, "rocminfo_raw.txt")
        self.attrs = os.path.join(td, "device_attrs.json")
        self.bin = os.path.join(td, "s5_budget_stub.py")
        self.marker = os.path.join(td, "child_ran.txt")
        # 桩扫描器：--print-device 打印一行身份 JSON（UUID 取夹具原文里的第 0 张 GPU）
        self.uuid_canon = "6f2a1c9d1b2e4c3d8a9f0e1d2c3b4a59"
        with open(self.bin, "w") as f:
            f.write(
                "#!/usr/bin/env python3\n"
                "import hashlib,json,os,sys\n"
                "if len(sys.argv)==2 and sys.argv[1]=='--print-device':\n"
                "    d={'schema':'s5-device-identity/1','index':0,'arch':'gfx936',"
                "'uuid':%r,'uuid_note':'','visible_env':{'HIP_VISIBLE_DEVICES':'-',"
                "'ROCR_VISIBLE_DEVICES':'-','CUDA_VISIBLE_DEVICES':'-'},"
                "'exe_sha256':hashlib.sha256(open(os.path.abspath(__file__),'rb').read()).hexdigest(),"
                "'preflight_utc':'2026-12-13T00:00:00Z'}\n"
                "    print(json.dumps(d)); sys.exit(0)\n"
                "open(%r,'w').write('ran')\nsys.exit(0)\n" % (self.uuid_canon, self.marker))
        os.chmod(self.bin, 0o755)
        self.src = os.path.join(td, "s5_budget_v3.cu")
        with open(self.src, "w") as f:
            f.write("// integration fixture source\n")
        self.prereg = os.path.join(td, "prereg.json")
        self.record = os.path.join(td, "launch_record.json")
        self.ckpt = os.path.join(td, "ckpt")
        self.write_prereg()

    def write_prereg(self, mutate=None):
        doc = {
            "schema": 3,
            "status": "FROZEN",
            "execution_approved": True,
            "device_evidence_contract": {"runtime_correspondence": {"required_level": "uuid_exact"}},
            "platform": {"offload_arch": "gfx936", "device": "1x DCU (fixture)"},
            "device_policy": {"approved_collector_sha256": [sha256(COLLECTOR)],
                              "max_attr_age_seconds": 3600},
            "binding": {"binary_sha256": sha256(self.bin),
                        "source_sha256": sha256(self.src),
                        "launcher_sha256": sha256(LAUNCHER)},
            "frozen_params": {
                "k": 8, "m": 4, "nbytes": 1,
                "target_hex": "00",
                "salt_hex": "50514243533542323830000000000000000000000000",
                "hash_budget": 1020, "batches": 255, "hash_remainder": 0,
                "seg_len": 64, "wave": 64, "cap": 64,
                "segmented_pause_allowed": True,
            },
        }
        if mutate:
            mutate(doc)
        with open(self.prereg, "w") as f:
            json.dump(doc, f)

    def collect(self, from_file=False, extra=()):
        """真实调用采集器；现场模式跑桩 rocminfo。"""
        cmd = [sys.executable, COLLECTOR, "--out", self.attrs, "--raw", self.raw]
        if from_file:
            src = os.path.join(self.td, "given_raw.txt")
            with open(src, "w") as f:
                f.write(self.raw_text)
            cmd += ["--from-file", src]
        else:
            cmd += ["--tool", "rocminfo", "--tool-path", self.fake_tool]
        cmd += list(extra)
        return subprocess.run(cmd, capture_output=True, text=True)

    def launch(self, extra=(), attrs=None, record=None, drop=()):
        cmd = [sys.executable, LAUNCHER,
               "--prereg", self.prereg,
               "--expect-prereg-sha256", sha256(self.prereg),
               "--binary", self.bin,
               "--source", self.src,
               "--device-attrs", attrs or self.attrs,
               "--expect-collector-sha256", sha256(COLLECTOR),
               "--ckpt", self.ckpt,
               "--record", record or self.record]
        cmd += list(extra)
        return subprocess.run(cmd, capture_output=True, text=True)

    def child_ran(self):
        return os.path.exists(self.marker)

    def reset(self):
        for p in (self.marker, self.record, self.record + ".tmp"):
            if os.path.exists(p):
                os.unlink(p)
        if os.path.isdir(self.ckpt):
            shutil.rmtree(self.ckpt)


def negative(tag, env, run, expect_tag, expect_rc=2):
    """负向用例：具体标签 + 退出码 + 子进程未启动 + 档案未创建。"""
    env.reset()
    r = run()
    blob = (r.stdout or "") + (r.stderr or "")
    ck(r.returncode == expect_rc and expect_tag in blob,
       "%s -> %s/%d" % (tag, expect_tag, expect_rc),
       "got rc=%d out=%r" % (r.returncode, blob.strip()[:200]))
    ck(not env.child_ran(), "%s: child not executed" % tag,
       "marker exists")
    ck(not os.path.exists(env.record), "%s: no run record created" % tag)


def main():
    with tempfile.TemporaryDirectory() as td:
        print("[1] 采集器现场产物 → 启动器 formal（端到端正向）")
        env = Env(td)
        r = env.collect()
        ck(r.returncode == 0, "collector runs the on-device tool", r.stderr.strip())
        doc = json.load(open(env.attrs))
        ck(doc["mode"] == "on_device", "collector marks mode=on_device")
        ck(doc["devices"][0]["offload_arch"] == "gfx936",
           "devices[0] carries offload_arch (same key the launcher reads)")
        ck(doc["offload_arch"] == "gfx936" and doc["device_count"] == 1,
           "top-level arch and device_count agree with the single GPU")
        ck("现场" in doc["note"], "on-device note states it was collected here")

        r = env.launch()
        ck(r.returncode == 0, "launcher accepts the collector output as-is", r.stderr.strip())
        ck(env.child_ran(), "child executed after all gates passed")
        ck(os.path.exists(env.record), "run record written")
        rec = json.load(open(env.record))
        ck(rec["status"] == "COMPLETED" and rec["record_stage"] == "FINAL",
           "record reaches FINAL/COMPLETED")
        ck(rec["binding_notes"]["offload_arch"] == "gfx936",
           "record notes the verified device arch")
        ck(rec["binding_notes"]["device_attrs_sha256"] == sha256(env.attrs),
           "record digests the device attrs file")
        ck("--seg-len" in rec["argv"] and "51539607552" not in rec["argv"],
           "argv carries the fixture seg_len (not a default)")
        ck(rec["prereg_status"] == "FROZEN" and rec["execution_approved"] is True,
           "gate status recorded from prereg")

        print("[2] 离线解析（--from-file）必须被 formal 拒收")
        env2 = Env(td)
        r = env2.collect(from_file=True)
        ck(r.returncode == 0, "collector still parses an offline file", r.stderr.strip())
        d2 = json.load(open(env2.attrs))
        ck(d2["mode"] == "offline_from_file", "offline mode recorded explicitly")
        ck("离线" in d2["note"], "offline note no longer claims on-site collection")
        negative("offline attrs refused", env2, lambda: env2.launch(),
                 "REFUSED_DEVICE_ATTRS_MODE")

        print("[3] 多 GPU / 非扫描设备必须拒绝")
        env3 = Env(td, RAW_TWO_GPU)
        r = env3.collect()
        ck(r.returncode == 0 and len(json.load(open(env3.attrs))["devices"]) == 2,
           "collector enumerates both GPUs")
        negative("two GPUs refused", env3, lambda: env3.launch(),
                 "REFUSED_DEVICE_SELECTION")
        r = env3.collect(extra=("--device", "1"))
        ck(r.returncode != 0 and "REFUSED_DEVICE_NOT_ZERO" in (r.stdout + r.stderr),
           "collector refuses --device 1 without explicit opt-in",
           (r.stdout + r.stderr).strip()[:200])

        print("[4] 采集器身份与时间")
        env4 = Env(td)
        env4.collect()
        d4 = json.load(open(env4.attrs))
        d4.pop("collector")
        nocol = os.path.join(td, "attrs_nocollector.json")
        json.dump(d4, open(nocol, "w"))
        negative("collector block removed", env4,
                 lambda: env4.launch(attrs=nocol), "REFUSED_COLLECTOR_INCOMPLETE")

        env5 = Env(td)
        env5.collect()
        d5 = json.load(open(env5.attrs))
        d5["collected_utc"] = "not-a-date"
        badtime = os.path.join(td, "attrs_badtime.json")
        json.dump(d5, open(badtime, "w"))
        negative("collected_utc not ISO-8601", env5,
                 lambda: env5.launch(attrs=badtime), "REFUSED_DEVICE_ATTRS_TIME")

        env6 = Env(td)
        env6.collect()
        d6 = json.load(open(env6.attrs))
        d6["collected_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                            time.gmtime(time.time() - 3 * 3600))
        stale = os.path.join(td, "attrs_stale.json")
        json.dump(d6, open(stale, "w"))
        negative("collected_utc beyond validity window", env6,
                 lambda: env6.launch(attrs=stale), "REFUSED_DEVICE_ATTRS_STALE")
        negative("--max-attr-age cannot extend the prereg window", env6,
                 lambda: env6.launch(extra=("--max-attr-age", "86400"), attrs=stale),
                 "REFUSED_ATTR_AGE_INCREASE")
        env6.write_prereg(lambda d: d["device_policy"].update(max_attr_age_seconds=86400))
        r = env6.launch(attrs=stale)
        ck(r.returncode == 0, "wider prereg policy accepts the same file", r.stderr.strip())
        rec6 = json.load(open(env6.record))
        ck(rec6["binding_notes"]["policy_max_attr_age_seconds"] == 86400
           and rec6["binding_notes"]["effective_max_attr_age_seconds"] == 86400,
           "record carries policy and effective age")

        print("[5] 未钉住采集器 / 采集器哈希不符")
        env7 = Env(td)
        env7.collect()
        cmd = [sys.executable, LAUNCHER, "--prereg", env7.prereg,
               "--expect-prereg-sha256", sha256(env7.prereg), "--binary", env7.bin,
               "--source", env7.src, "--device-attrs", env7.attrs,
               "--ckpt", env7.ckpt, "--record", env7.record]
        env7.reset()
        r = subprocess.run(cmd, capture_output=True, text=True)
        ck(r.returncode == 2 and "REFUSED_COLLECTOR_UNPINNED" in (r.stdout + r.stderr),
           "collector hash not pinned -> REFUSED_COLLECTOR_UNPINNED",
           (r.stdout + r.stderr).strip()[:200])
        ck(not env7.child_ran() and not os.path.exists(env7.record),
           "unpinned collector: child not executed, no record")
        r = env7.launch(extra=("--expect-collector-sha256", "a" * 64))
        ck(r.returncode == 2 and "REFUSED_COLLECTOR_NOT_APPROVED" in (r.stdout + r.stderr),
           "collector outside the approved list -> REFUSED_COLLECTOR_NOT_APPROVED",
           (r.stdout + r.stderr).strip()[:200])

        print("[6] 设备清单必须能由原文独立复算")
        env8 = Env(td)
        env8.collect()
        d8 = json.load(open(env8.attrs))
        d8["devices"][0]["offload_arch"] = "gfx942"
        d8["offload_arch"] = "gfx942"
        forged = os.path.join(td, "attrs_forged_arch.json")
        json.dump(d8, open(forged, "w"))
        negative("arch edited, raw untouched", env8,
                 lambda: env8.launch(attrs=forged), "REFUSED_DEVICE_ATTRS_FROM_RAW")

        print("[7] 设备证据策略来自预注册")
        env10 = Env(td)
        env10.collect()
        env10.write_prereg(lambda d: d.pop("device_policy"))
        negative("device_policy absent", env10, lambda: env10.launch(),
                 "REFUSED_DEVICE_POLICY_MISSING")
        env11 = Env(td)
        env11.collect()
        env11.write_prereg(lambda d: d["device_policy"].update(
            approved_collector_sha256=["b" * 64]))
        negative("collector not approved by prereg policy", env11,
                 lambda: env11.launch(), "REFUSED_COLLECTOR_NOT_APPROVED")

        print("[8] 设备身份只到架构+UUID 列表")
        env12 = Env(td)
        env12.collect()
        d12 = json.load(open(env12.attrs))
        d12["devices"][0]["uuid"] = "GPU-invented"
        uuidp = os.path.join(td, "attrs_uuid.json")
        json.dump(d12, open(uuidp, "w"))
        negative("uuid edited, raw untouched", env12,
                 lambda: env12.launch(attrs=uuidp), "REFUSED_DEVICE_ATTRS_UUID_FROM_RAW")
        env13 = Env(td)
        env13.collect()
        d13 = json.load(open(env13.attrs))
        d13["device_identity_scope"] = "device_identity_verified"
        scopep = os.path.join(td, "attrs_scope.json")
        json.dump(d13, open(scopep, "w"))
        negative("identity scope overclaimed", env13,
                 lambda: env13.launch(attrs=scopep), "REFUSED_DEVICE_ATTRS_SCOPE")
        d13b = json.load(open(env13.attrs))
        ck(d13b.get("device_identity_scope") == "arch_and_uuid_lists_only"
           and "不证明扫描器实际使用了该设备" in d13b.get("identity_note", ""),
           "collector itself states the arch+uuid-only scope")

        print("[9] 平台声明与采集器实测不一致")
        env9 = Env(td)
        env9.collect()
        env9.write_prereg(lambda d: d["platform"].update(offload_arch="gfx942"))
        negative("prereg platform vs measured arch", env9,
                 lambda: env9.launch(), "REFUSED_PLATFORM_MISMATCH")

    print("[integration] checks=%d failed=%d" % (N[0], FAIL[0]))
    return 0 if FAIL[0] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())