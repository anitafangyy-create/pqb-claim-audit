#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""launcher_gate_probe —— 在无 GPU 机器上逐条验证启动器的门。

设计约束（按审核要求）：
  - 每个负向用例都从"完整可通过"的夹具出发，只改变一个条件；
  - 断言拒绝的具体标签，而不只是退出码（否则可能被后面的门误拦而"假通过"）；
  - 断言子进程未启动（桩二进制被调用才写标记文件），并检查运行档案与检查点目录未被创建；
  - "档案已存在"用例要求原档案字节不变。

不启动真实扫描：binary 是写标记文件后立即退出的桩脚本。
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
LAUNCHER = os.path.join(HERE, "..", "s5_launcher.py")
COLLECTOR = os.path.join(HERE, "..", "s5_device_attrs.py")

PARAMS = {
    "k": 8, "m": 4, "nbytes": 1, "target_hex": "00",
    "salt_hex": "50514243533542323830000000000000000000000000",
    "hash_budget": 1020, "batches": 255, "hash_remainder": 0,
    "seg_len": 64, "wave": 64, "cap": 64,
    "segmented_pause_allowed": True,
}

CASES = []
FAILS = []


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Case:
    def __init__(self, root, name):
        self.name = name
        self.dir = os.path.join(root, name)
        os.makedirs(self.dir)
        self.mark = os.path.join(self.dir, "child_started.marker")
        self.bin = os.path.join(self.dir, "stub.py")
        self.stub_uuid = "3f2a9c110d4b4e6a9f102b7c5d8e1a44"
        self.write_stub()
        self.src = os.path.join(self.dir, "src.cu")
        with open(self.src, "w") as f:
            f.write("// demo\n")
        self.raw = os.path.join(self.dir, "rocminfo.txt")
        self.write_raw("gfx936", "GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44")
        self.attrs = os.path.join(self.dir, "device_attrs.json")
        self.attrs_doc = {
            "schema": "s5-device-attrs/1", "mode": "on_device",
            "collected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": os.uname().nodename,
            "collector": {"version": "s5-device-attrs/1.0",
                          "path": os.path.abspath(COLLECTOR), "sha256": sha(COLLECTOR)},
            "tool": {"name": "rocminfo", "version": "stub", "command": "rocminfo"},
            "tool_output": {"path": self.raw, "sha256": sha(self.raw),
                            "bytes": os.path.getsize(self.raw)},
            "devices": [{"index": 0, "offload_arch": "gfx936", "name": "gfx936",
                         "uuid": "GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44"}],
            "selected_index": 0, "offload_arch": "gfx936", "device_count": 1,
            "device_identity_scope": "arch_and_uuid_lists_only",
        }
        self.write_attrs()

        self.prereg = os.path.join(self.dir, "prereg.json")
        self.rec = os.path.join(self.dir, "run.json")
        self.ckpt = os.path.join(self.dir, "ckpt")
        self.doc = {
            "schema": 3, "status": "FROZEN", "execution_approved": True,
            "device_policy": {"approved_collector_sha256": [sha(COLLECTOR)],
                              "max_attr_age_seconds": 3600},
            "frozen_params": dict(PARAMS),
            "device_evidence_contract": {"runtime_correspondence": {"required_level": "uuid_exact"}},
            "platform": {"offload_arch": "gfx936"},
            "binding": {"binary_sha256": sha(self.bin), "source_sha256": sha(self.src),
                        "launcher_sha256": sha(LAUNCHER)},
        }

    def write_stub(self, arch="gfx936", uuid=None, vis=None, rc=0, exe_sha=None,
                   lines=1, self_destruct=False):
        """桩二进制：--print-device 输出一行身份 JSON（exe_sha256 自算），其余调用写标记后退出。"""
        uuid = self.stub_uuid if uuid is None else uuid
        v = vis if vis is not None else {"HIP_VISIBLE_DEVICES": "-",
                                         "ROCR_VISIBLE_DEVICES": "-",
                                         "CUDA_VISIBLE_DEVICES": "-"}
        body = (
            "#!/usr/bin/env python3\n"
            "import hashlib,json,os,sys\n"
            "if len(sys.argv)==2 and sys.argv[1]=='--print-device':\n"
            "    if %d: sys.exit(%d)\n"
            "    d={'schema':'s5-device-identity/1','index':0,'arch':%r,'uuid':%r,"
            "'uuid_note':'','visible_env':%r,'exe_sha256':%r or "
            "hashlib.sha256(open(os.path.abspath(__file__),'rb').read()).hexdigest(),"
            "'preflight_utc':'2026-12-13T00:00:00Z'}\n"
            "    for _ in range(%d): print(json.dumps(d))\n"
            "    if %r: os.unlink(os.path.abspath(__file__))\n"
            "    sys.exit(0)\n"
            "open(os.environ['S5LG_MARK'],'w').write('x')\n"
            "sys.exit(0)\n") % (rc, rc, arch, uuid, v, exe_sha, lines, self_destruct)
        with open(self.bin, "w") as f:
            f.write(body)
        os.chmod(self.bin, 0o755)
        if hasattr(self, "doc"):
            self.doc["binding"]["binary_sha256"] = sha(self.bin)
        return self

    def write_raw(self, arch, uuid_line):
        with open(self.raw, "w") as f:
            f.write("Agent 2\n  Name: %s\n  Device Type: GPU\n  Uuid: %s\n" % (arch, uuid_line))
        if hasattr(self, "attrs_doc"):
            self.attrs_doc["tool_output"]["sha256"] = sha(self.raw)
            self.attrs_doc["tool_output"]["bytes"] = os.path.getsize(self.raw)
            self.write_attrs()

    def set_uuid_everywhere(self, uuid_text):
        self.write_raw("gfx936", uuid_text)
        self.write_attrs({"devices": [{"index": 0, "offload_arch": "gfx936",
                                       "uuid": uuid_text}]})

    def write_attrs(self, over=None, drop=()):
        doc = dict(self.attrs_doc)
        if over:
            doc.update(over)
        for k in drop:
            doc.pop(k, None)
        json.dump(doc, open(self.attrs, "w"))
        return self.attrs

    def write(self):
        with open(self.prereg, "w", encoding="utf-8") as f:
            json.dump(self.doc, f)
        return self.prereg

    def argv(self, drop=(), extra=(), binary=None, record=None):
        a = [sys.executable, LAUNCHER, "--prereg", self.write(), "--binary", binary or self.bin,
             "--ckpt", self.ckpt, "--expect-prereg-sha256", sha(self.prereg),
             "--record", record or self.rec,
             "--expect-collector-sha256", sha(COLLECTOR)]
        if "--source" not in drop:
            a += ["--source", self.src]
        if "--device-attrs" not in drop:
            a += ["--device-attrs", self.attrs]
        return a + list(extra)

    def run(self, argv):
        env = dict(os.environ)
        for k in ("HIP_VISIBLE_DEVICES", "ROCR_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES"):
            env.pop(k, None)
        env["S5LG_MARK"] = self.mark
        return subprocess.run(argv, capture_output=True, text=True, env=env)


def check(label, cond, detail=""):
    if cond:
        print("    ok   %s" % label)
    else:
        print("    FAIL %s %s" % (label, detail))
        FAILS.append(label)


def positive(root):
    c = Case(root, "00_baseline_pass")
    r = c.run(c.argv())
    check("baseline rc=0", r.returncode == 0, "got %d %s" % (r.returncode, r.stderr.strip()))
    check("baseline child started (marker exists)", os.path.exists(c.mark))
    check("baseline record COMPLETED", json.load(open(c.rec))["status"] == "COMPLETED")
    # 桩二进制不建检查点；这里只断言启动器确实执行了子进程


def negative(root, name, mutate=None, drop=(), extra=(), want_rc=2, want_tag=None,
             binary=None, pre_record=None, want_no_child=True):
    c = Case(root, name)
    if mutate:
        mutate(c)
    if pre_record:
        pre_record(c)
    before = None
    if pre_record and os.path.exists(c.rec):
        before = open(c.rec, "rb").read()
    r = c.run(c.argv(drop=drop, extra=extra, binary=binary))
    ok_rc = r.returncode == want_rc
    ok_tag = (want_tag in r.stderr) if want_tag else True
    check("%s rc=%d" % (name, want_rc), ok_rc, "got %d" % r.returncode)
    check("%s tag %s" % (name, want_tag), ok_tag, "stderr=%r" % r.stderr.strip()[:160])
    if want_no_child:
        check("%s child not started" % name, not os.path.exists(c.mark))
    if before is None:
        check("%s record not created" % name, not os.path.exists(c.rec))
    else:
        check("%s record unchanged" % name, open(c.rec, "rb").read() == before)
    check("%s ckpt not created" % name, not os.path.isdir(c.ckpt))
    check("%s no traceback" % name, "Traceback" not in r.stderr)
    CASES.append(name)
    return c, r


def main():
    root = tempfile.mkdtemp(prefix="s5lg_")
    try:
        print("[launcher gate probe] launcher=%s sha256=%s" % (os.path.abspath(LAUNCHER), sha(LAUNCHER)))
        print("  [positive baseline]")
        positive(root)

        print("  [prereg field gates]")
        negative(root, "01_missing_wave",
                 mutate=lambda c: c.doc["frozen_params"].pop("wave"), want_tag="REFUSED_PREREG_FIELD")
        negative(root, "02_missing_cap",
                 mutate=lambda c: c.doc["frozen_params"].pop("cap"), want_tag="REFUSED_PREREG_FIELD")
        negative(root, "03_k_above_scanner_range",
                 mutate=lambda c: c.doc["frozen_params"].update(k=257, nbytes=257),
                 want_tag="REFUSED_PREREG_FIELD")
        negative(root, "04_nbytes_above_scanner_range",
                 mutate=lambda c: c.doc["frozen_params"].update(nbytes=9), want_tag="REFUSED_PREREG_FIELD")
        negative(root, "05_not_frozen",
                 mutate=lambda c: c.doc.update(status="DRAFT_FOR_REVIEW"), want_tag="REFUSED_PREREG_NOT_FROZEN")
        negative(root, "06_budget_broken",
                 mutate=lambda c: c.doc["frozen_params"].update(batches=254),
                 want_tag="REFUSED_PREREG_BUDGET")

        print("  [binding gates]")
        negative(root, "07_empty_platform",
                 mutate=lambda c: c.doc.update(platform={}), want_tag="REFUSED_PLATFORM_BINDING")
        negative(root, "08_empty_binding",
                 mutate=lambda c: c.doc.update(binding={}), want_tag="REFUSED_BINARY_BINDING")
        negative(root, "09_source_omitted", drop=("--source",), want_tag="REFUSED_SOURCE_BINDING")
        negative(root, "10_device_attrs_omitted", drop=("--device-attrs",),
                 want_tag="REFUSED_PLATFORM_UNVERIFIED")
        negative(root, "11_attrs_host_mismatch",
                 mutate=lambda c: json.dump(dict(json.load(open(c.attrs)), host="another-host"),
                                            open(c.attrs, "w")),
                 want_tag="REFUSED_DEVICE_ATTRS_HOST")
        negative(root, "12_attrs_raw_mismatch",
                 mutate=lambda c: json.dump(
                     dict(json.load(open(c.attrs)),
                          tool_output={"path": c.raw, "sha256": "0" * 64, "bytes": 1}),
                     open(c.attrs, "w")), want_rc=3, want_tag="REFUSED_DEVICE_ATTRS_RAW_MISMATCH")
        negative(root, "13_attrs_handwritten",
                 mutate=lambda c: json.dump({"offload_arch": "gfx936"}, open(c.attrs, "w")),
                 want_tag="REFUSED_DEVICE_ATTRS_INCOMPLETE")
        negative(root, "14_arch_mismatch",
                 mutate=lambda c: c.doc.update(platform={"offload_arch": "gfx90a"}),
                 want_tag="REFUSED_PLATFORM_MISMATCH")
        negative(root, "15_launcher_sha_mismatch",
                 mutate=lambda c: c.doc["binding"].update(launcher_sha256="9" * 64),
                 want_rc=3, want_tag="REFUSED_LAUNCHER_MISMATCH")
        negative(root, "16_source_sha_mismatch",
                 mutate=lambda c: c.doc["binding"].update(source_sha256="9" * 64),
                 want_rc=3, want_tag="REFUSED_SOURCE_MISMATCH")

        print("  [arguments, record and durability gates]")
        negative(root, "17_pause_not_allowed",
                 mutate=lambda c: c.doc["frozen_params"].pop("segmented_pause_allowed"),
                 extra=("--max-segments", "2"), want_tag="REFUSED_PAUSE_NOT_ALLOWED")
        negative(root, "18_max_segments_not_integer", extra=("--max-segments", "abc"),
                 want_tag="REFUSED_ARGUMENT")
        negative(root, "19_max_segments_overflow",
                 extra=("--max-segments", "18446744073709551616"), want_tag="REFUSED_ARGUMENT")
        negative(root, "20_param_override", extra=("--k", "40"), want_tag="REFUSED_PARAM_OVERRIDE")
        negative(root, "21_record_exists",
                 pre_record=lambda c: open(c.rec, "w").write('{"keep": 1}\n'),
                 want_tag="REFUSED_RECORD_EXISTS")
        # 目录不是目录：建档案即失败，仍在启动前拒绝（fsync 本身失败的情形见启动器 selftest 的注入用例）
        negative(root, "22_record_dir_invalid",
                 pre_record=lambda c: (open(c.dir + "/not_a_dir", "w").write("x"),
                                       setattr(c, "rec", c.dir + "/not_a_dir/run.json")),
                 want_rc=3, want_tag="REFUSED_RECORD_UNWRITABLE", want_no_child=True)

        print("  [device evidence contract]")
        negative(root, "25_attrs_offline_mode",
                 mutate=lambda c: c.write_attrs({"mode": "offline_from_file"}),
                 want_tag="REFUSED_DEVICE_ATTRS_MODE")
        negative(root, "26_collector_block_missing",
                 mutate=lambda c: c.write_attrs(drop=("collector",)),
                 want_tag="REFUSED_COLLECTOR_INCOMPLETE")
        negative(root, "27_collector_hash_not_pinned",
                 extra=("--expect-collector-sha256", ""),
                 want_tag="REFUSED_COLLECTOR_UNPINNED")
        negative(root, "28_collector_hash_mismatch",
                 mutate=lambda c: c.write_attrs(
                     {"collector": {"version": "s5-device-attrs/1.1",
                                    "path": os.path.abspath(COLLECTOR), "sha256": "a" * 64}}),
                 extra=("--expect-collector-sha256", "a" * 64),
                 want_tag="REFUSED_COLLECTOR_NOT_APPROVED")
        negative(root, "29_attrs_stale",
                 mutate=lambda c: c.write_attrs(
                     {"collected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                     time.gmtime(time.time() - 3 * 3600))}),
                 want_tag="REFUSED_DEVICE_ATTRS_STALE")
        negative(root, "30_attrs_bad_time",
                 mutate=lambda c: c.write_attrs({"collected_utc": "not-a-date"}),
                 want_tag="REFUSED_DEVICE_ATTRS_TIME")
        negative(root, "31_non_scanning_device",
                 mutate=lambda c: c.write_attrs(
                     {"devices": [{"index": 0, "offload_arch": "gfx936"},
                                  {"index": 1, "offload_arch": "gfx936"}],
                      "selected_index": 1, "device_count": 2}),
                 want_tag="REFUSED_DEVICE_SELECTION")
        negative(root, "32_arch_not_from_raw",
                 mutate=lambda c: c.write_attrs(
                     {"devices": [{"index": 0, "offload_arch": "gfx942"}],
                      "offload_arch": "gfx942"}),
                 want_tag="REFUSED_DEVICE_ATTRS_FROM_RAW")
        negative(root, "33_device_count_disagrees",
                 mutate=lambda c: c.write_attrs({"device_count": 4}),
                 want_tag="REFUSED_DEVICE_ATTRS_DEVICES_DISAGREE")
        negative(root, "34_missing_device_policy",
                 mutate=lambda c: c.doc.pop("device_policy"),
                 want_tag="REFUSED_DEVICE_POLICY_MISSING")
        negative(root, "35_collector_not_in_approved_list",
                 mutate=lambda c: c.doc["device_policy"].update(
                     approved_collector_sha256=["b" * 64]),
                 want_tag="REFUSED_COLLECTOR_NOT_APPROVED")
        negative(root, "36_attr_age_increase",
                 extra=("--max-attr-age", "86400"), want_tag="REFUSED_ATTR_AGE_INCREASE")
        negative(root, "37_uuid_not_from_raw",
                 mutate=lambda c: c.write_attrs(
                     {"devices": [{"index": 0, "offload_arch": "gfx936",
                                   "uuid": "GPU-invented"}]}),
                 want_tag="REFUSED_DEVICE_ATTRS_UUID_FROM_RAW")
        negative(root, "38_identity_scope_overclaim",
                 mutate=lambda c: c.write_attrs(
                     {"device_identity_scope": "device_identity_verified"}),
                 want_tag="REFUSED_DEVICE_ATTRS_SCOPE")
        c = Case(root, "39_attr_age_shortened_ok")
        c.doc["device_policy"]["max_attr_age_seconds"] = 7200
        r = c.run(c.argv(extra=("--max-attr-age", "600")))
        check("39_attr_age_shortened_ok rc=0", r.returncode == 0, r.stderr.strip()[:160])
        rec = json.load(open(c.rec))
        check("39_attr_age_shortened_ok effective age recorded",
              rec["binding_notes"]["effective_max_attr_age_seconds"] == 600)
        check("39_attr_age_shortened_ok policy age recorded",
              rec["binding_notes"]["policy_max_attr_age_seconds"] == 7200)
        CASES.append("39_attr_age_shortened_ok")

        print("  [runtime device correspondence]")
        negative(root, "40_preflight_no_output",
                 mutate=lambda c: c.write_stub(lines=0),
                 want_tag="REFUSED_DEVICE_PREFLIGHT_SYNTAX")
        negative(root, "41_preflight_exe_mismatch",
                 mutate=lambda c: c.write_stub(exe_sha="0" * 64), want_rc=3,
                 want_tag="REFUSED_DEVICE_PREFLIGHT_BINARY")
        negative(root, "42_preflight_uuid_mismatch",
                 mutate=lambda c: c.write_stub(uuid="ff" * 16),
                 want_tag="REFUSED_DEVICE_RUNTIME_UUID_MISMATCH")
        negative(root, "43_preflight_arch_mismatch",
                 mutate=lambda c: c.write_stub(arch="gfx90a"),
                 want_tag="REFUSED_DEVICE_RUNTIME_MISMATCH")
        negative(root, "44_visibility_remap",
                 mutate=lambda c: c.write_stub(
                     vis={"HIP_VISIBLE_DEVICES": "1", "ROCR_VISIBLE_DEVICES": "-",
                          "CUDA_VISIBLE_DEVICES": "-"}),
                 want_tag="REFUSED_VISIBILITY_POLICY")
        negative(root, "45_preflight_child_rc",
                 mutate=lambda c: c.write_stub(rc=3), want_rc=3,
                 want_tag="REFUSED_DEVICE_PREFLIGHT_FAILED")
        negative(root, "46_attrs_uuid_unusable",
                 mutate=lambda c: c.set_uuid_everywhere("GPU-aaaa"),
                 want_tag="REFUSED_DEVICE_UUID_FORMAT")
        negative(root, "47_correspondence_not_declared",
                 mutate=lambda c: c.doc.pop("device_evidence_contract"),
                 want_tag="REFUSED_DEVICE_CORRESPONDENCE_REQUIRED")
        c = Case(root, "48_baseline_records_runtime_identity")
        r = c.run(c.argv())
        check("48_baseline_records_runtime_identity rc=0", r.returncode == 0, r.stderr.strip()[:160])
        rec = json.load(open(c.rec))
        check("48 record carries device_runtime uuid",
              (rec.get("device_runtime") or {}).get("uuid") == "3f2a9c110d4b4e6a9f102b7c5d8e1a44")
        check("48 record states achieved correspondence level",
              (rec.get("device_correspondence") or {}).get("achieved_level") == "uuid_exact")
        check("48 argv carries expected device identity",
              "--expect-device-uuid" in rec["argv"] and "--expect-device-arch" in rec["argv"])
        CASES.append("48_baseline_records_runtime_identity")

        print("  [launch failure]")
        c = Case(root, "23_launch_failed")
        # 预检可执行、打印身份后自删；随后的真正启动必然 OSError(ENOENT) → LAUNCH_FAILED
        c.write_stub(self_destruct=True)
        r = c.run(c.argv())
        check("23_launch_failed rc=4", r.returncode == 4, "got %d" % r.returncode)
        check("23_launch_failed tag", "REFUSED_LAUNCH_FAILED" in r.stderr, r.stderr.strip()[:160])
        check("23_launch_failed child not started", not os.path.exists(c.mark))
        rec = json.load(open(c.rec))
        check("23_launch_failed record FINAL/LAUNCH_FAILED",
              rec["record_stage"] == "FINAL" and rec["status"] == "LAUNCH_FAILED")
        check("23_launch_failed record has reason and time",
              bool(rec.get("launch_error")) and bool(rec.get("finished_utc")))
        check("23_launch_failed no traceback", "Traceback" not in r.stderr)

        print("  [real draft]")
        d = Case(root, "24_real_draft")
        real = os.path.join(HERE, "..", "results", "s5_prereg_v3_draft.json")
        r = subprocess.run([sys.executable, LAUNCHER, "--prereg", real, "--binary", d.bin,
                            "--ckpt", d.ckpt, "--expect-prereg-sha256", sha(real),
                            "--source", d.src, "--device-attrs", d.attrs,
                            "--record", d.rec,
                            "--expect-collector-sha256", sha(COLLECTOR)],
                           capture_output=True, text=True,
                           env=dict(os.environ, S5LG_MARK=d.mark))
        check("24_real_draft rc=2", r.returncode == 2, "got %d" % r.returncode)
        check("24_real_draft tag", "REFUSED_PREREG_NOT_FROZEN" in r.stderr, r.stderr.strip()[:160])
        check("24_real_draft child not started", not os.path.exists(d.mark))
        check("24_real_draft record not created", not os.path.exists(d.rec))

        total = len(FAILS)
        print("[launcher gate probe] cases=%d failed_labels=%d" % (len(CASES) + 1, total))
        return 0 if total == 0 else 1
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())