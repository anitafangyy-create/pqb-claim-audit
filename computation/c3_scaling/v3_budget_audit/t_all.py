#!/usr/bin/env python3
"""S5 v3.1 分段检查点机制测试套件（在 DCU 节点上运行）。

覆盖：参考实现对拍、分段不变性、前缀绑定、尾部隔离与重入幂等、前缀损坏拒绝、
参数不符拒绝、绑定强制（二进制 + 预注册）、CAP 全局判据与缓冲溢出、单写者互斥、
v2/v3 确定性等价、结构边界、自检摘要、下界标志持久化、首段中断重扫、
恢复日志残缺/损坏处理、计划段数溢出与严格整数解析。

夹具一律以 --synthetic-unbound 运行（离线合成，不构成绑定证据）；绑定路径单独用 T7 验证。

用法：
  S5_V3_BIN=./s5_budget_v3_dcu S5_V2_BIN=/workspace/s5_budget_v2r2_1_dcu \
  S5_WORK=/tmp/s5v3_tests python3 t_all.py
"""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import fcntl
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import s5_ref  # noqa: E402

BIN = os.environ.get("S5_V3_BIN", os.path.join(HERE, "s5_budget_v3_dcu"))
V2 = os.environ.get("S5_V2_BIN", "/workspace/s5_budget_v2r2_1_dcu")
WORK = os.environ.get("S5_WORK", "/tmp/s5v3_tests")
LAUNCHER = os.environ.get("S5_LAUNCHER", os.path.normpath(os.path.join(HERE, "..", "s5_launcher.py")))
COLLECTOR = os.environ.get("S5_COLLECTOR", os.path.normpath(os.path.join(HERE, "..", "s5_device_attrs.py")))


def v2_available():
    return os.path.isfile(V2) and os.access(V2, os.X_OK)

with open(os.path.join(HERE, "fixtures.json"), encoding="utf-8") as f:
    FIX = json.load(f)

K, M, NBYTES = FIX["k"], FIX["m"], FIX["nbytes"]
TARGET, SALT = FIX["target_hex"], FIX["salt_hex"]
NB, SEG, WAVE, CAP = FIX["n_batches"], FIX["seg_len"], FIX["wave"], FIX["cap"]
REF = s5_ref.scan(SALT, TARGET, M, 0, NB)
REF_IDX = [h[0] for h in REF]
REF_VAR = [h[1] for h in REF]


class Suite:
    def __init__(self):
        self.n = 0
        self.fail = 0
        self.skips = 0
        self.details = []

    def skip(self, label):
        """环境依赖未满足：单列计数，既不计 PASS 也不计 FAIL。"""
        self.skips += 1
        print("    SKIP %s" % label)

    def check(self, cond, label):
        self.n += 1
        if not cond:
            self.fail += 1
            self.details.append(label)
            print("    FAIL %s" % label)
        return bool(cond)

    def eq(self, got, want, label):
        return self.check(got == want, "%s (got=%r want=%r)" % (label, got, want))


S = Suite()


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fresh(name):
    d = os.path.join(WORK, name)
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d)
    return d


def cmd(d, n=NB, seg=SEG, wave=WAVE, cap=CAP, target=TARGET, salt=SALT, extra=(), bind=False):
    base = [
        BIN, "--k", str(K), "--m", str(M), "--nbytes", str(NBYTES),
        "--target", target, "--salt", salt,
        "--n-batches", str(n), "--seg-len", str(seg),
        "--wave", str(wave), "--cap", str(cap), "--ckpt", d,
    ]
    if not bind:
        base.append("--synthetic-unbound")
    return base + list(extra)


def cmd_raw(d, n, seg, wave, cap, kk, nb, target, extra=()):
    return [BIN, "--k", str(kk), "--m", str(M), "--nbytes", str(nb), "--target", target,
            "--salt", SALT, "--n-batches", str(n), "--seg-len", str(seg), "--wave", str(wave),
            "--cap", str(cap), "--ckpt", d, "--synthetic-unbound"] + list(extra)


def reseal(text):
    """按程序自身的规则重算 self_sha256，用于构造"结构被改但摘要自洽"的检查点。"""
    p = text.rfind(',"self_sha256":"')
    body = text[:p] + "}"
    return text[:p] + ',"self_sha256":"%s"}\n' % hashlib.sha256(body.encode()).hexdigest()


def mk_prereg(d, tag="prereg"):
    """写一份假的预注册文件（只为验证"程序自算摘要并核对"这条路径），返回 (路径, 摘要)。"""
    path = os.path.join(d, "%s.json" % tag)
    body = '{"schema":3,"status":"TEST_FIXTURE","execution_approved":false,"tag":"%s"}\n' % tag
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    return path, hashlib.sha256(body.encode()).hexdigest()


def run(args, cwd=None, env=None):
    e = None
    if env is not None:
        e = dict(os.environ)
        for k, v in env.items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, env=e)


def parse(p):
    try:
        return json.loads(p.stdout)
    except Exception:
        return {}


def ckpt(d):
    with open(os.path.join(d, "ckpt.json"), encoding="utf-8") as f:
        return json.load(f)


def hits_of(d):
    p = os.path.join(d, "hits.jsonl")
    if not os.path.exists(p):
        return []
    out = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                o = json.loads(line)
                out.append((o["idx"], o["v"]))
    return out


def ckpt_self_sha_ok(d):
    with open(os.path.join(d, "ckpt.json"), encoding="utf-8") as f:
        text = f.read()
    p = text.rfind(',"self_sha256":"')
    if p < 0:
        return False
    body = text[:p] + "}"
    hexpart = text[p + 16:p + 16 + 64]
    return hashlib.sha256(body.encode()).hexdigest() == hexpart


def head(name):
    print("\n[%s]" % name)


# ------------------------------------------------------------------ T0
def t0_selftest():
    head("t0_selftest")
    rv3 = run([BIN, "--selftest"])
    S.eq(rv3.returncode, 0, "v3 selftest rc")
    if v2_available():
        rv2 = run([V2, "--selftest"])
        S.eq(rv2.returncode, 0, "v2 selftest rc")
        S.check(rv3.stdout == rv2.stdout, "v2/v3 selftest vectors identical")
    else:
        # 环境依赖未满足：v2 二进制不在，既不能算 PASS，也不得归因于 v3 实现
        S.skip("v2 selftest rc / vectors identical：%s 不存在或不可执行" % V2)
    rh = run([BIN, "--binary-sha256-only"])
    S.eq(rh.returncode, 0, "binary-sha256-only rc")
    S.eq(rh.stdout.strip(), sha256_file(BIN), "self-hash equals sha256sum of binary")


# ------------------------------------------------------------------ T1
def t1_reference():
    head("t1_reference")
    d = fresh("t1")
    r = run(cmd(d))
    o = parse(r)
    S.eq(r.returncode, 0, "rc")
    S.eq(o.get("range_complete"), 1, "range_complete")
    S.eq(o.get("covered_end"), NB, "covered_end")
    S.eq(o.get("range_scanned_batches"), NB, "range_scanned_batches")
    S.eq(o.get("hits_committed"), len(REF), "hits_committed == reference count")
    S.eq(o.get("indices"), REF_IDX, "indices == reference")
    S.eq(o.get("first_hit_variant"), REF_VAR, "variants == reference")
    S.eq(o.get("dup_removed"), 0, "dup_removed")
    S.check(o.get("hashes_actual_spent_is_lower_bound") == 0, "fresh run is not a lower bound")
    c = ckpt(d)
    S.eq(c["seg_count"], 4, "seg_count")
    S.eq(c["seg_starts"], [0, 64, 128, 192], "seg_starts")
    S.eq(c["seg_ends"], [64, 128, 192, 256], "seg_ends")
    S.eq(c["batches_valid"], NB, "batches_valid")
    hb = os.path.getsize(os.path.join(d, "hits.jsonl"))
    S.eq(c["hits_prefix_bytes"], hb, "prefix bytes == file size")
    S.eq(c["hits_prefix_sha256"], sha256_file(os.path.join(d, "hits.jsonl")), "prefix sha == file sha")
    S.eq(c["hits_prefix_records"], len(REF), "prefix records == reference")
    S.check(ckpt_self_sha_ok(d), "ckpt self_sha verifies independently")
    S.eq(hits_of(d), REF, "hits.jsonl == reference")


# ------------------------------------------------------------------ T2
def t2_segmentation():
    head("t2_segmentation")
    for seg in (256, 64, 16):
        d = fresh("t2_%d" % seg)
        r = run(cmd(d, seg=seg, wave=16 if seg == 16 else seg))
        o = parse(r)
        S.eq(r.returncode, 0, "rc seg=%d" % seg)
        S.eq(o.get("indices"), REF_IDX, "indices independent of seg_len=%d" % seg)
        S.eq(o.get("hits_committed"), len(REF), "committed count seg=%d" % seg)
        S.eq(len(ckpt(d)["seg_starts"]), 256 // seg if seg <= 256 else 1, "segment count seg=%d" % seg)


# ------------------------------------------------------------------ T3
def t3_prefix_growth():
    head("t3_prefix_growth")
    d = fresh("t3")
    for k in (1, 2, 3):
        r = run(cmd(d, extra=["--max-segments", "1"]))
        o = parse(r)
        S.eq(r.returncode, 6, "rc partial k=%d" % k)
        S.eq(o.get("range_complete"), 0, "range_complete=0 while partial k=%d" % k)
        c = ckpt(d)
        S.eq(c["seg_count"], k, "seg_count after k=%d" % k)
        S.eq(c["hits_prefix_bytes"], os.path.getsize(os.path.join(d, "hits.jsonl")),
             "prefix bytes trace file size k=%d" % k)
        S.eq(c["hits_prefix_sha256"], sha256_file(os.path.join(d, "hits.jsonl")),
             "prefix sha trace file sha k=%d" % k)
    r = run(cmd(d, extra=["--max-segments", "1"]))
    o = parse(r)
    S.eq(r.returncode, 0, "final segment completes rc")
    S.eq(o.get("indices"), REF_IDX, "indices after staged commits")
    S.eq(o.get("hashes_actual_spent_is_lower_bound"), 0, "graceful segment stop is not a lower bound")
    S.eq(o.get("rescanned_batches"), 0, "graceful segment stop does not rescan")
    c = ckpt(d)
    S.eq(o.get("hashes_actual_spent"), sum(c["seg_spent"]), "spent equals sum of committed segment spends")
    # R-4：名义量与节省量必须与"本次启动"同区间
    S.eq(o.get("hashes_nominal_this_run"), (o.get("covered_end") - o.get("start")) * M,
         "nominal_this_run uses this-run interval")
    S.eq(o.get("hashes_saved"), o.get("hashes_nominal_this_run") - o.get("hashes_actual"),
         "hashes_saved computed on one interval")


# ------------------------------------------------------------------ T4
def t4_quarantine_and_idempotency():
    head("t4_quarantine")
    d = fresh("t4")
    r = run(cmd(d, extra=["--max-segments", "2"]))
    S.eq(r.returncode, 6, "partial rc before garbage")
    c0 = ckpt(d)
    prefix = c0["hits_prefix_bytes"]
    good = hits_of(d)
    tail = b'{"idx":%d,"v":0}\n{"idx":999,"v":' % (good[0][0] if good else 0)
    with open(os.path.join(d, "hits.jsonl"), "ab") as f:
        f.write(tail)
    full_before = sha256_file(os.path.join(d, "hits.jsonl"))
    qsrc = os.path.join(WORK, "t4_prefix_state")
    if os.path.exists(qsrc):
        shutil.rmtree(qsrc)
    shutil.copytree(d, qsrc)
    r = run(cmd(d))
    o = parse(r)
    S.eq(r.returncode, 0, "resume rc")
    S.eq(o.get("ignored_uncommitted_records"), 1, "one complete uncommitted record ignored")
    S.eq(o.get("quarantine_events"), 1, "one quarantine event")
    qdir = os.path.join(d, "quarantine")
    qs = sorted(os.listdir(qdir)) if os.path.isdir(qdir) else []
    S.eq(len(qs), 1, "one quarantine file")
    if qs:
        with open(os.path.join(qdir, qs[0]), "rb") as f:
            S.check(f.read() == tail, "quarantine file holds the exact tail bytes")
            S.eq(sha256_file(os.path.join(qdir, qs[0])), hashlib.sha256(tail).hexdigest(),
                 "quarantine file sha == tail sha (note full file differs: %s)" % full_before[:8])
    S.eq(o.get("indices"), REF_IDX, "final indices == reference")
    S.eq(hits_of(d), REF, "hits.jsonl has no duplicates after rescan")
    c1 = ckpt(d)
    S.eq(c1["hits_prefix_sha256"], sha256_file(os.path.join(d, "hits.jsonl")), "prefix sha matches after recovery")

    # 重入幂等：di 保持"尾部已复制、日志已记录、主文件尚未截断"的崩溃现场
    di = fresh("t4_idem")
    for name in ("ckpt.json", "hits.jsonl"):
        shutil.copy(os.path.join(qsrc, name), os.path.join(di, name))
    shutil.copy(os.path.join(d, "recovery.log"), os.path.join(di, "recovery.log"))
    shutil.copytree(os.path.join(d, "quarantine"), os.path.join(di, "quarantine"))
    r = run(cmd(di))
    o = parse(r)
    S.eq(r.returncode, 0, "re-entry rc")
    S.eq(o.get("quarantine_events"), 1, "re-entry reuses the recorded event, no duplicate log line")
    S.eq(len(os.listdir(os.path.join(di, "quarantine"))), 1, "re-entry keeps a single quarantine file")
    S.eq(o.get("ignored_uncommitted_records"), 1, "re-entry counts the same ignored record once")
    S.eq(o.get("indices"), REF_IDX, "re-entry indices == reference")
    S.check(ckpt_self_sha_ok(di), "re-entry checkpoint self_sha verifies")


# ------------------------------------------------------------------ T5/T6/T12
def t5_prefix_corruption():
    head("t5_prefix_corruption")
    d = fresh("t5")
    run(cmd(d))
    p = os.path.join(d, "hits.jsonl")
    data = bytearray(open(p, "rb").read())
    data[3] = (data[3] + 1) % 256
    with open(p, "wb") as f:
        f.write(data)
    bad = sha256_file(p)
    c0 = ckpt(d)
    r = run(cmd(d))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_PREFIX_MISMATCH" in r.stderr, "reason REFUSED_PREFIX_MISMATCH")
    S.eq(sha256_file(p), bad, "file untouched after refusal")
    S.eq(ckpt(d)["seg_count"], c0["seg_count"], "ckpt untouched after refusal")


def t6_param_mismatch():
    head("t6_param_mismatch")
    d = fresh("t6")
    run(cmd(d))
    c0 = sha256_file(os.path.join(d, "ckpt.json"))
    r = run(cmd(d, target="01"))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_PARAM_MISMATCH" in r.stderr, "reason REFUSED_PARAM_MISMATCH")
    S.eq(sha256_file(os.path.join(d, "ckpt.json")), c0, "ckpt untouched")


def t12_ckpt_tamper():
    head("t12_ckpt_tamper")
    d = fresh("t12")
    run(cmd(d))
    p = os.path.join(d, "ckpt.json")
    text = open(p, encoding="utf-8").read()
    i = text.rfind('"self_sha256":"')
    j = i + len('"self_sha256":"')
    flip = "0" if text[j] != "0" else "1"
    text = text[:j] + flip + text[j + 1:]
    open(p, "w", encoding="utf-8").write(text)
    r = run(cmd(d))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_CKPT_CORRUPT" in r.stderr, "reason REFUSED_CKPT_CORRUPT")


# ------------------------------------------------------------------ T7/T8/T9/T13
def t7_binary_binding():
    head("t7_binding")
    good = sha256_file(BIN)
    # ① 三个绑定输入缺一不可：预期二进制、预注册摘要、预注册文件本体
    d = fresh("t7a")
    r = run(cmd(d, bind=True))
    S.eq(r.returncode, 2, "no binding flags rc")
    S.check("REFUSED_BINDING_REQUIRED" in r.stderr, "binding is mandatory without --synthetic-unbound")
    S.check(not os.path.exists(os.path.join(d, "ckpt.json")), "no checkpoint written without binding")
    r = run(cmd(d, bind=True, extra=["--expect-binary-sha256", good]))
    S.eq(r.returncode, 2, "missing prereg rc")
    S.check("REFUSED_BINDING_REQUIRED" in r.stderr, "prereg identity is mandatory")
    pf, ps = mk_prereg(d)
    r = run(cmd(d, bind=True, extra=["--expect-binary-sha256", good, "--prereg-sha256", ps]))
    S.eq(r.returncode, 2, "missing --prereg-file rc")
    S.check("--prereg-file is mandatory" in r.stderr, "prereg file itself is mandatory")
    S.check(not os.path.exists(os.path.join(d, "ckpt.json")), "no checkpoint without prereg file")
    # ② 预期二进制不符
    d2 = fresh("t7b")
    pf2, ps2 = mk_prereg(d2)
    r = run(cmd(d2, bind=True, extra=["--expect-binary-sha256", "0" * 64,
                                      "--prereg-sha256", ps2, "--prereg-file", pf2]))
    S.eq(r.returncode, 4, "wrong binary rc")
    S.check("REFUSED_BINARY_MISMATCH" in r.stderr, "reason REFUSED_BINARY_MISMATCH")
    S.check(not os.path.exists(os.path.join(d2, "ckpt.json")), "no checkpoint on binary mismatch")
    # ③ 预注册摘要格式
    r = run(cmd(d2, bind=True, extra=["--expect-binary-sha256", good, "--prereg-sha256", "zz",
                                      "--prereg-file", pf2]))
    S.eq(r.returncode, 2, "bad prereg format rc")
    S.check("REFUSED_PREREG_FORMAT" in r.stderr, "reason REFUSED_PREREG_FORMAT")
    # ③b 只声明任意摘要、但文件内容对不上 → 必须拒绝（这正是"只记录传入摘要"的边界）
    d2b = fresh("t7b2")
    pf2b, _ = mk_prereg(d2b)
    r = run(cmd(d2b, bind=True, extra=["--expect-binary-sha256", good,
                                       "--prereg-sha256", "a" * 64, "--prereg-file", pf2b]))
    S.eq(r.returncode, 4, "declared digest not matching the file rc")
    S.check("REFUSED_PREREG_MISMATCH" in r.stderr, "reason REFUSED_PREREG_MISMATCH")
    S.check(not os.path.exists(os.path.join(d2b, "ckpt.json")), "no checkpoint when prereg digest mismatches")
    # ③c 预注册文件不可读
    r = run(cmd(d2b, bind=True, extra=["--expect-binary-sha256", good, "--prereg-sha256", "a" * 64,
                                       "--prereg-file", os.path.join(d2b, "no_such_prereg.json")]))
    S.eq(r.returncode, 3, "unreadable prereg file rc")
    S.check("REFUSED_PREREG_UNREADABLE" in r.stderr, "reason REFUSED_PREREG_UNREADABLE")
    # ④ 正确绑定：参数指纹里出现 binding_mode、实测 prereg sha256 与二进制哈希
    d3 = fresh("t7c")
    pf3, ps3 = mk_prereg(d3)
    r = run(cmd(d3, bind=True, extra=["--expect-binary-sha256", good,
                                      "--prereg-sha256", ps3, "--prereg-file", pf3]))
    S.eq(r.returncode, 0, "bound run rc")
    c = ckpt(d3)
    S.eq(c["params"]["binding_mode"], "prereg", "binding_mode recorded")
    S.eq(c["params"]["prereg_sha256"], ps3, "prereg_sha256 equals digest computed from the file")
    S.eq(c["params"]["binary_sha256"], good, "binary sha recorded in params")
    o = parse(r)
    S.eq(o.get("binary_bound"), 1, "output marks binary_bound")
    S.eq(o.get("prereg_bytes_verified"), 1, "output marks prereg_bytes_verified (bytes, not content)")
    # ⑤ 换预注册或换模式都不能续跑同一检查点
    pf3b, ps3b = mk_prereg(d3, "prereg_alt")
    r = run(cmd(d3, bind=True, extra=["--expect-binary-sha256", good,
                                      "--prereg-sha256", ps3b, "--prereg-file", pf3b]))
    S.eq(r.returncode, 4, "prereg change rc")
    S.check("REFUSED_PARAM_MISMATCH" in r.stderr, "prereg change refused")
    r = run(cmd(d3))
    S.eq(r.returncode, 4, "synthetic mode cannot continue a bound checkpoint rc")
    S.check("REFUSED_PARAM_MISMATCH" in r.stderr, "mode mismatch refused")
    # ⑥ 合成模式在输出里显式标注，且不宣称预注册已核验
    d4 = fresh("t7d")
    o = parse(run(cmd(d4)))
    S.eq(o.get("binding_mode"), "synthetic_unbound", "synthetic mode marked in output")
    S.eq(o.get("binary_bound"), 0, "synthetic run is not binary-bound")
    S.eq(o.get("prereg_bytes_verified"), 0, "synthetic run does not claim prereg verification")
    S.check("prereg_verified" not in o, "old field name is gone (name must not overclaim)")


def t8_cap():
    head("t8_cap")
    # 设备缓冲被截断：cap=1，首段 [0,100) 内有 2 个命中 → H>CAP，拒收且不提交该段
    d = fresh("t8a")
    r = run(cmd(d, n=256, seg=100, wave=100, cap=1))
    S.eq(r.returncode, 5, "rc refused on cap")
    S.check("REFUSED_HITS_CAP_BUFFER_OVERFLOW" in r.stderr, "buffer overflow reported separately")
    hb = os.path.join(d, "hits.jsonl")
    S.check((not os.path.exists(hb)) or os.path.getsize(hb) == 0, "no hits committed")
    c = ckpt(d)
    S.eq(c["seg_count"], 0, "no segment committed")
    S.eq(c["phase"], "idle", "phase reset to idle after refusal")
    # 后段溢出：前段提交保留，溢出段不提交
    d2 = fresh("t8b")
    r = run(cmd(d2, cap=1))
    S.eq(r.returncode, 5, "rc refused when a later segment overflows")
    c2 = ckpt(d2)
    S.eq(c2["seg_count"], 1, "only the segment before overflow is committed")
    S.eq(c2["phase"], "idle", "phase idle after later-segment refusal")


def t15_cap_global_scope():
    head("t15_cap_global_scope")
    # 全局上限必须是"启动时已提交量 + 本进程累计"，不能把本进程前几段已提交的命中再加一遍。
    # 夹具 5 个命中分布 1/1/2/1；cap=6 时旧判据会在第 3~4 段误拒（hp_records+H 重复计），新判据必须跑完。
    d = fresh("t15")
    r = run(cmd(d, cap=6))
    o = parse(r)
    S.eq(r.returncode, 0, "cap=6 above true total (5) completes")
    S.eq(o.get("hits_committed"), len(REF), "all hits committed")
    S.eq(o.get("indices"), REF_IDX, "indices == reference")
    S.eq(ckpt(d)["seg_count"], 4, "all four segments committed")
    # 边界：cap 恰等于真实总数
    d2 = fresh("t15b")
    r = run(cmd(d2, cap=len(REF)))
    S.eq(r.returncode, 0, "cap == total hits allowed")
    S.eq(parse(r).get("hits_committed"), len(REF), "boundary run commits every hit")
    # 真实溢出仍拒收，且只保留溢出段之前的提交
    d3 = fresh("t15c")
    r = run(cmd(d3, cap=len(REF) - 1))
    S.eq(r.returncode, 5, "cap below total refused")
    c = ckpt(d3)
    S.eq(c["seg_count"], 3, "segments before overflow kept")
    S.eq(c["hits_prefix_records"], 4, "hits before overflow kept")
    S.eq(c["phase"], "idle", "phase reset after refusal")


def t9_single_writer():
    head("t9_single_writer")
    d = fresh("t9")
    lf = open(os.path.join(d, ".lock"), "w")
    fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    r = run(cmd(d))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_CONCURRENT" in r.stderr, "reason REFUSED_CONCURRENT")
    fcntl.flock(lf, fcntl.LOCK_UN)
    lf.close()


def t13_start_without_ckpt():
    head("t13_start_without_ckpt")
    d = fresh("t13")
    r = run(cmd(d, extra=["--start", "64"]))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_START_WITHOUT_CKPT" in r.stderr, "reason REFUSED_START_WITHOUT_CKPT")


# ------------------------------------------------------------------ T10
def t10_v2_v3_equivalence():
    head("t10_v2_v3_equivalence")
    if not v2_available():
        # 环境依赖未满足：整组跳过，单独计数，不计 PASS 也不计入 v3 缺陷
        S.skip("t10 全部断言：%s 不存在或不可执行" % V2)
        return
    d = fresh("t10")
    a = run([V2, str(K), str(M), str(NBYTES), TARGET, SALT, str(NB), str(NB), str(CAP)])
    b = run(cmd(d, seg=NB, wave=NB))
    S.eq(a.returncode, 0, "v2 rc")
    S.eq(b.returncode, 0, "v3 rc")
    oa, ob = parse(a), parse(b)
    for key in ("k", "m", "nbytes", "n", "hits_total", "hits_saved", "hits_dropped",
                "hashes_nominal", "hashes_actual", "cap", "waves", "indices", "first_hit_variant"):
        S.eq(ob.get(key), oa.get(key), "common field %s equal" % key)
    for key in ("q_m", "lambda_model", "lambda_variant_level"):
        S.check(abs(float(ob.get(key, 0)) - float(oa.get(key, 0))) <= 1e-15 * max(1.0, abs(float(oa.get(key, 0)))),
                "float field %s equal" % key)


# ------------------------------------------------------------------ T11
def t11_structure_edges():
    head("t11_structure_edges")
    d = fresh("t11")
    r = run(cmd(d, n=100, seg=64, wave=8))
    o = parse(r)
    S.eq(r.returncode, 0, "rc tail-not-wave-multiple")
    S.eq(o.get("covered_end"), 100, "covered_end == NBATCH")
    c = ckpt(d)
    S.eq(c["seg_starts"], [0, 64], "two segments")
    S.eq(c["seg_ends"], [64, 100], "tail end clamped to NBATCH")
    S.eq(c["segments_planned"], 2, "planned segments")
    # 正式参数算术（不执行）
    nb = 2932031007402
    seg = 12 * 2 ** 32
    planned = (nb + seg - 1) // seg
    S.eq(planned, 57, "real params: 57 segments")
    S.eq(nb - (planned - 1) * seg, 45812984490, "real params: last segment length")


def t14_kill_resume():
    head("t14_kill_resume")
    n = 1 << 28
    seg = 1 << 26          # 4 段，每段约 0.1 s，便于稳定打断在段内
    target, kk, nb = "000000", 24, 3
    a = fresh("t14_cont")
    ra = run(cmd_raw(a, n, seg, seg, 4096, kk, nb, target))
    oa = parse(ra)
    S.eq(ra.returncode, 0, "continuous run rc")
    killed_mid = False
    c0 = None
    for attempt, delay in enumerate((0.40, 0.55, 0.70, 0.90)):
        b = fresh("t14_kill")
        args = cmd_raw(b, n, seg, seg, 4096, kk, nb, target)
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        proc.kill()
        proc.wait()
        c0 = ckpt(b)
        if c0["phase"] == "scanning":
            killed_mid = True
            break
    S.check(killed_mid, "SIGKILL landed inside a segment (attempts=%d)" % (attempt + 1))
    if not killed_mid:
        print("    WARNING: could not land mid-segment; crash test inconclusive")
    r = run(args)
    o = parse(r)
    S.eq(r.returncode, 0, "resume after SIGKILL rc")
    S.eq(o.get("indices"), oa.get("indices"), "resume indices == continuous run indices")
    S.eq(o.get("hits_committed"), oa.get("hits_committed"), "resume hit count == continuous run")
    S.check(ckpt_self_sha_ok(b), "post-resume checkpoint self_sha verifies")
    c1 = ckpt(b)
    S.eq(c1["hits_prefix_sha256"], sha256_file(os.path.join(b, "hits.jsonl")), "post-resume prefix sha")
    S.eq(bool(o.get("hashes_actual_spent_is_lower_bound")), killed_mid,
         "lower-bound flag tracks mid-segment interruption")
    S.eq(c1["rescanned_batches"], seg if killed_mid else 0, "rescanned == interrupted segment length")
    # 崩溃点取决于 kill 时刻：可能落在段 0 内（seg_count=0），也可能已提交若干段。
    # 段计数本身不可复现，因此不打印也不断言；只保留与实现语义相关的两项事实。
    print("    killed_mid_segment=%s rescanned=%d" % (killed_mid, c1["rescanned_batches"]))


def t16_lower_bound_persists():
    head("t16_lower_bound_persists")
    n, seg, kk, nb, target = 1 << 27, 1 << 26, 24, 3, "000000"
    killed, c0, args = False, None, None
    for delay in (0.20, 0.30, 0.45, 0.60):
        d = fresh("t16")
        args = cmd_raw(d, n, seg, seg, 4096, kk, nb, target)
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        p.kill()
        p.wait()
        c0 = ckpt(d)
        if c0["phase"] == "scanning":
            killed = True
            break
    S.check(killed, "SIGKILL landed inside a segment")
    if not killed:
        print("    WARNING: could not land mid-segment; lower-bound persistence test inconclusive")
    r = run(args)
    o1 = parse(r)
    S.eq(r.returncode, 0, "resume rc")
    S.eq(o1.get("hashes_actual_spent_is_lower_bound"), 1, "resume reports lower bound")
    # 关键回归：再启动一次（没有任何新工作），历史下界不能被"本次启动未中断"覆盖成精确值
    r2 = run(args)
    o2 = parse(r2)
    S.eq(r2.returncode, 0, "idle restart rc")
    S.eq(o2.get("n"), 0, "idle restart scans nothing")
    S.eq(o2.get("hashes_actual_spent_is_lower_bound"), 1, "historical lower-bound flag persists")
    S.eq(o2.get("hashes_actual_spent"), o1.get("hashes_actual_spent"), "spent unchanged on idle restart")
    S.eq(o2.get("indices"), o1.get("indices"), "indices stable on idle restart")


def t17_first_segment_interrupt():
    head("t17_first_segment_interrupt")
    n = seg = 1 << 27
    kk, nb, target = 24, 3, "000000"
    landed, c0, args = False, None, None
    for delay in (0.10, 0.15, 0.20, 0.25, 0.30):
        d = fresh("t17")
        args = cmd_raw(d, n, seg, seg, 4096, kk, nb, target)
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(delay)
        p.kill()
        p.wait()
        c0 = ckpt(d)
        if c0["phase"] == "scanning" and c0["seg_count"] == 0:
            landed = True
            break
    S.check(landed, "SIGKILL landed inside the first segment (seg_count==0)")
    if not landed:
        print("    WARNING: could not land in first segment; rescan accounting test inconclusive")
    r = run(args)
    o = parse(r)
    S.eq(r.returncode, 0, "resume rc")
    S.eq(o.get("hashes_actual_spent_is_lower_bound"), 1, "lower bound set")
    # 首段中断（run_start==0）也必须记为一次整段重扫
    S.eq(o.get("rescanned_batches"), seg if landed else 0, "first-segment interruption counted as rescan")
    c1 = ckpt(os.path.join(WORK, "t17"))
    S.eq(c1["rescanned_batches"], seg if landed else 0, "checkpoint records rescan for segment 0")


def t18_recovery_log_torn():
    head("t18_recovery_log_torn")
    d = fresh("t18")
    run(cmd(d, extra=["--max-segments", "2"]))
    c0 = ckpt(d)
    prefix = c0["hits_prefix_bytes"]
    tail = b'{"idx":999,"v":0}\n{"idx":1000,"v":'
    with open(os.path.join(d, "hits.jsonl"), "ab") as f:
        f.write(tail)
    td = hashlib.sha256(tail).hexdigest()
    qd = os.path.join(d, "quarantine")
    os.makedirs(qd, exist_ok=True)
    qn = os.path.join(qd, "tail_%d_%d_%s.jsonl" % (prefix, len(tail), td[:12]))
    with open(qn, "wb") as f:
        f.write(tail)
    full = ('{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":%d,'
            '"tail_bytes":%d,"tail_sha256":"%s","complete_records":1,"truncated_line":1}'
            % (prefix, len(tail), td))
    with open(os.path.join(d, "recovery.log"), "w", encoding="utf-8") as f:
        f.write(full[:len(full) // 2])          # 日志写到一半崩溃：无换行结尾
    S.check(not open(os.path.join(d, "recovery.log"), encoding="utf-8").read().endswith("\n"),
            "constructed state: recovery.log torn")
    r = run(cmd(d))
    o = parse(r)
    S.eq(r.returncode, 0, "torn log is repaired and the run resumes")
    log = open(os.path.join(d, "recovery.log"), encoding="utf-8").read()
    S.check(log.endswith("\n"), "log repaired to a complete line")
    S.eq(len([x for x in log.splitlines() if x.strip()]), 1, "exactly one event line after repair")
    S.eq(o.get("quarantine_events"), 1, "torn fragment not counted as an extra event")
    S.eq(o.get("ignored_uncommitted_records"), 1, "ignored count taken from the repaired line")
    # R-12：残缺字节在修日志之前已落盘，且记录了修复事件
    rep = os.path.join(d, "recovery_repairs.log")
    S.check(os.path.exists(rep), "recovery_repairs.log exists")
    reps = [json.loads(x) for x in open(rep, encoding="utf-8").read().splitlines() if x.strip()]
    S.eq(len(reps), 1, "exactly one repair event")
    S.eq(reps[0]["event"], "repair_torn_log", "repair event type")
    S.eq(reps[0]["torn_bytes"], len(full) // 2, "repair event records the fragment length")
    frag = full[:len(full) // 2].encode()
    S.eq(reps[0]["torn_sha256"], hashlib.sha256(frag).hexdigest(), "repair event records the fragment digest")
    saved = reps[0]["torn_saved"]
    S.check(os.path.exists(saved), "fragment copy exists on disk")
    S.eq(open(saved, "rb").read(), frag, "fragment copy bytes equal the original torn bytes")
    S.eq(o.get("recovery_log_repairs"), 1, "output reports one repair")
    S.eq(o.get("indices"), REF_IDX, "indices == reference after torn-log recovery")
    S.eq(hits_of(d), REF, "hits file rebuilt without duplicates")
    r2 = run(cmd(d))
    o2 = parse(r2)
    S.eq(r2.returncode, 0, "second run after repair rc")
    reps2 = [x for x in open(rep, encoding="utf-8").read().splitlines() if x.strip()]
    S.eq(len(reps2), 1, "re-entry does not duplicate the repair event")
    S.eq(len([x for x in os.listdir(qd) if x.startswith("tornlog_")]), 1, "re-entry does not duplicate the fragment copy")
    S.eq(o2.get("recovery_log_repairs"), 1, "re-entry reports the same single repair")


def t19_recovery_log_corrupt():
    head("t19_recovery_log_corrupt")
    # ① 有未提交尾部 + 完整但不可解析的日志行：必须在截断前拒绝
    d = fresh("t19a")
    run(cmd(d, extra=["--max-segments", "2"]))
    with open(os.path.join(d, "hits.jsonl"), "ab") as f:
        f.write(b'{"idx":999,"v":0}\n')
    sz_before = os.path.getsize(os.path.join(d, "hits.jsonl"))
    ck_before = sha256_file(os.path.join(d, "ckpt.json"))
    with open(os.path.join(d, "recovery.log"), "w", encoding="utf-8") as f:
        f.write('{"event":"quarantine_tail"}\n')
    r = run(cmd(d))
    S.eq(r.returncode, 3, "rc refused before truncation")
    S.check("REFUSED_QUARANTINE_FAILED" in r.stderr and "not a valid quarantine_tail" in r.stderr,
            "reason names the invalid entry")
    S.eq(os.path.getsize(os.path.join(d, "hits.jsonl")), sz_before, "hits tail not truncated on refusal")
    S.eq(sha256_file(os.path.join(d, "ckpt.json")), ck_before, "checkpoint untouched on refusal")
    # ② 无未提交尾部 + 不可解析日志行
    d2 = fresh("t19b")
    run(cmd(d2))
    with open(os.path.join(d2, "recovery.log"), "w", encoding="utf-8") as f:
        f.write('{"event":"quarantine_tail"}\n')
    r = run(cmd(d2))
    S.eq(r.returncode, 4, "rc refused on corrupt recovery log")
    S.check("REFUSED_RECOVERY_LOG_CORRUPT" in r.stderr, "reason REFUSED_RECOVERY_LOG_CORRUPT")


def t20_planned_overflow_and_parse():
    head("t20_planned_overflow_and_parse")
    # ① 大 NBATCH 下的计划段数：旧写法 (N+L-1) 会溢出
    huge = (1 << 64) - 1
    d = fresh("t20a")
    args = [BIN, "--k", "8", "--m", "1", "--nbytes", "1", "--target", "00", "--salt", SALT,
            "--n-batches", str(huge), "--seg-len", "2", "--wave", "2", "--cap", "4096",
            "--ckpt", d, "--synthetic-unbound", "--max-segments", "1"]
    r = run(args)
    S.eq(r.returncode, 6, "huge range stops by --max-segments")
    c = ckpt(d)
    S.eq(c["segments_planned"], huge // 2 + 1, "planned segments computed without overflow")
    S.eq(c["seg_count"], 1, "one segment committed")
    # ② 严格整数解析：前导零与溢出都判为损坏（self_sha 已按程序规则重算）
    d2 = fresh("t20b")
    run(cmd(d2))
    p = os.path.join(d2, "ckpt.json")
    t = open(p, encoding="utf-8").read()
    open(p, "w", encoding="utf-8").write(reseal(re.sub(r'"seg_count":(\d+)', r'"seg_count":0\1', t)))
    r = run(cmd(d2))
    S.eq(r.returncode, 4, "leading zero refused")
    S.check("REFUSED_CKPT_CORRUPT" in r.stderr, "leading zero treated as corruption")
    d3 = fresh("t20c")
    run(cmd(d3))
    p3 = os.path.join(d3, "ckpt.json")
    t = open(p3, encoding="utf-8").read()
    open(p3, "w", encoding="utf-8").write(reseal(re.sub(r'"segments_planned":\d+',
                                                        '"segments_planned":99999999999999999999999', t)))
    r = run(cmd(d3))
    S.eq(r.returncode, 4, "integer overflow refused")
    S.check("REFUSED_CKPT_CORRUPT" in r.stderr, "overflowing integer treated as corruption")


def t21_recovery_log_io_error():
    head("t21_recovery_log_io_error")
    # ① 无未提交尾部 + recovery.log 读不出来（用目录制造 EISDIR）：必须停止恢复，不能当空日志
    d = fresh("t21a")
    run(cmd(d))
    rp = os.path.join(d, "recovery.log")
    if os.path.exists(rp):
        os.remove(rp)
    os.makedirs(rp)
    ck_before = sha256_file(os.path.join(d, "ckpt.json"))
    r = run(cmd(d))
    S.eq(r.returncode, 3, "unreadable recovery.log rc")
    S.check("REFUSED_RECOVERY_LOG_UNREADABLE" in r.stderr, "reason REFUSED_RECOVERY_LOG_UNREADABLE")
    S.eq(sha256_file(os.path.join(d, "ckpt.json")), ck_before, "checkpoint untouched")
    # ② 有未提交尾部 + recovery.log 读不出来：拒绝发生在截断之前
    d2 = fresh("t21b")
    run(cmd(d2, extra=["--max-segments", "2"]))
    with open(os.path.join(d2, "hits.jsonl"), "ab") as f:
        f.write(b'{"idx":999,"v":0}\n')
    sz = os.path.getsize(os.path.join(d2, "hits.jsonl"))
    rp2 = os.path.join(d2, "recovery.log")
    if os.path.exists(rp2):
        os.remove(rp2)
    os.makedirs(rp2)
    r = run(cmd(d2))
    S.eq(r.returncode, 3, "unreadable recovery.log with pending tail rc")
    S.check("REFUSED_QUARANTINE_FAILED" in r.stderr, "reason REFUSED_QUARANTINE_FAILED")
    S.eq(os.path.getsize(os.path.join(d2, "hits.jsonl")), sz, "hits tail not truncated when the log is unreadable")
    # ③ 只有 ENOENT 才视为空日志：本来就没有 recovery.log 时正常运行
    d3 = fresh("t21c")
    S.check(not os.path.exists(os.path.join(d3, "recovery.log")), "no recovery.log at start")
    r = run(cmd(d3))
    S.eq(r.returncode, 0, "absent recovery.log is treated as empty")


def t22_strict_json():
    head("t22_strict_json")
    # 每种改法都按程序自身规则重算 self_sha256，确保拒绝来自结构校验而不是摘要不符
    def case(tag, mut):
        d = fresh(tag)
        run(cmd(d))
        p = os.path.join(d, "ckpt.json")
        t = open(p, encoding="utf-8").read()
        t2 = mut(t)
        S.check(t2 != t, "%s: mutation actually changed the file" % tag)
        open(p, "w", encoding="utf-8").write(reseal(t2))
        r = run(cmd(d))
        S.eq(r.returncode, 4, "%s rc" % tag)
        S.check("REFUSED_CKPT_CORRUPT" in r.stderr, "%s reason REFUSED_CKPT_CORRUPT" % tag)

    # ① 重复键
    case("t22a", lambda t: t.replace('"seg_count":4,', '"seg_count":4,"seg_count":4,', 1))
    # ② 数组尾逗号 [1,]
    case("t22b", lambda t: t.replace('"seg_starts":[0,64,128,192]', '"seg_starts":[0,64,128,192,]', 1))
    # ③ 结构错位：应为数组的位置放了对象
    case("t22c", lambda t: t.replace('"seg_starts":[0,64,128,192]', '"seg_starts":{"n":4}', 1))
    # ④ 非法字面量/多余字符：在 phase 值后插入垃圾
    case("t22d", lambda t: t.replace('"phase":"idle"', '"phase":"idle" {}', 1))
    # ⑤ 键集合不符（多一个未声明键）
    case("t22e", lambda t: t.replace('"phase":"idle"', '"phase":"idle","extra":1', 1))


def t23_torn_without_pending_tail():
    head("t23_torn_without_pending_tail")
    # 日志残缺、但没有待隔离尾部：拒绝继续（现有证据不足以安全恢复），且不得改动命中文件
    d = fresh("t23")
    run(cmd(d))
    hp = os.path.join(d, "hits.jsonl")
    sz = os.path.getsize(hp)
    hs = sha256_file(hp)
    with open(os.path.join(d, "recovery.log"), "w", encoding="utf-8") as f:
        f.write('{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":0,')
    r = run(cmd(d))
    S.eq(r.returncode, 4, "rc refused")
    S.check("REFUSED_RECOVERY_LOG_TORN" in r.stderr, "reason REFUSED_RECOVERY_LOG_TORN")
    S.eq(os.path.getsize(hp), sz, "hits file untouched")
    S.eq(sha256_file(hp), hs, "hits digest untouched")


def _mk_long_dir(tag, n=240):
    d = os.path.join(WORK, tag, "a" * n, "b" * n)
    os.makedirs(d, exist_ok=True)
    return d


def _torn_state(d, payload=b'{"idx":999,"v":0}\n'):
    """在已提交前缀之后追加未提交尾部，并把 recovery.log 写到一半。"""
    run(cmd(d, extra=["--max-segments", "2"]))
    with open(os.path.join(d, "hits.jsonl"), "ab") as f:
        f.write(payload)
    with open(os.path.join(d, "recovery.log"), "w", encoding="utf-8") as f:
        f.write('{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":0,')


def t24_repair_event_paths():
    head("t24_repair_event_paths")
    # ① 长路径：torn_saved 超过旧 fmt 的 512 字节缓冲，截断会让事件 JSON 非法或路径不存在
    d = _mk_long_dir("t24a")
    _torn_state(d)
    r = run(cmd(d))
    S.eq(r.returncode, 0, "long path: repair run rc")
    rep = os.path.join(d, "recovery_repairs.log")
    reps = [json.loads(x) for x in open(rep, encoding="utf-8").read().splitlines() if x.strip()]
    S.eq(len(reps), 1, "long path: one repair event")
    saved = reps[0]["torn_saved"]
    S.check(len(saved) > 512, "long path: saved path longer than the old 512-byte buffer (%d)" % len(saved))
    S.check(os.path.exists(saved), "long path: recorded path exists")
    S.eq(open(saved, "rb").read(), '{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":0,'.encode(),
         "long path: recorded path points at the real fragment")
    # ② 目录名含引号与反斜杠：不转义会生成非法 JSON
    d2 = os.path.join(WORK, 't24b', 'q"uote')
    d2 = os.path.join(d2, "back\\slash")
    os.makedirs(d2, exist_ok=True)
    _torn_state(d2)
    r = run(cmd(d2))
    S.eq(r.returncode, 0, "special chars: repair run rc")
    reps2 = [json.loads(x) for x in open(os.path.join(d2, "recovery_repairs.log"), encoding="utf-8").read().splitlines() if x.strip()]
    S.eq(len(reps2), 1, "special chars: event parses as JSON")
    saved2 = reps2[0]["torn_saved"]
    S.check('"' in saved2 and "\\" in saved2, "special chars: path keeps the quote and backslash")
    S.check(os.path.exists(saved2), "special chars: recorded path exists")
    S.eq(os.path.getsize(saved2), len('{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":0,'),
         "special chars: fragment size preserved")


def t25_ckpt_semantics():
    head("t25_ckpt_semantics")

    def case(tag, mut):
        d = fresh(tag)
        run(cmd(d))
        p = os.path.join(d, "ckpt.json")
        t = open(p, encoding="utf-8").read()
        t2 = mut(t)
        S.check(t2 != t, "%s: mutation changed the file" % tag)
        open(p, "w", encoding="utf-8").write(reseal(t2))
        r = run(cmd(d))
        S.eq(r.returncode, 4, "%s rc" % tag)
        S.check("REFUSED_CKPT_CORRUPT" in r.stderr, "%s reason REFUSED_CKPT_CORRUPT" % tag)
        return r

    # ① spent_lower_bound 只能 0/1
    case("t25a", lambda t: re.sub(r'"spent_lower_bound":\d+', '"spent_lower_bound":2', t))
    # ② phase=scanning 但 phase_seg_start 不是下一未提交段起点（全量跑完后应无剩余区间）
    def m2(t):
        t = re.sub(r'"phase":"idle"', '"phase":"scanning"', t)
        return re.sub(r'"phase_seg_start":\d+', '"phase_seg_start":0', t)
    r = case("t25b", m2)
    S.check("phase_seg_start" in r.stderr, "t25b reason names phase_seg_start")
    # ③ 单段执行量超过 batches*M
    def m3(t):
        vals = [int(x) for x in re.search(r'"seg_spent":\[([^\]]*)\]', t).group(1).split(",")]
        vals[0] += 100000
        t = re.sub(r'"seg_spent":\[[^\]]*\]', '"seg_spent":[%s]' % ", ".join(str(v) for v in vals), t)
        hs = int(re.search(r'"hashes_spent":(\d+)', t).group(1)) + 100000
        return re.sub(r'"hashes_spent":\d+', '"hashes_spent":%d' % hs, t)
    case("t25c", m3)
    # ④ 单段重扫量超过段长
    case("t25d", lambda t: re.sub(r'"seg_rescanned":\[0,', '"seg_rescanned":[65,', t).replace(
        '"rescanned_batches":0', '"rescanned_batches":65'))
    # ⑤ 已提交命中数超过 cap
    case("t25e", lambda t: re.sub(r'"hits_prefix_records":\d+', '"hits_prefix_records":65', t))
    # ⑥ 被改坏但摘要自洽的字段：hash_spent 与段之和不再一致
    case("t25f", lambda t: re.sub(r'"hashes_spent":\d+', '"hashes_spent":1', t))


def t26_repair_log_torn():
    head("t26_repair_log_torn")
    # 修复日志自身写到一半：保守拒绝（保全证据后需人工处理），不得自动"修复"
    d = fresh("t26")
    _torn_state(d)
    with open(os.path.join(d, "recovery_repairs.log"), "w", encoding="utf-8") as f:
        f.write('{"utc":"2026-12-10T00:00:00Z","event":"repair_torn_log","torn_bytes":12,')
    hp = os.path.join(d, "hits.jsonl")
    sz, hs = os.path.getsize(hp), sha256_file(hp)
    r = run(cmd(d))
    S.eq(r.returncode, 3, "torn repair log refused before truncation")
    S.check("REFUSED_QUARANTINE_FAILED" in r.stderr, "reason REFUSED_QUARANTINE_FAILED")
    S.eq(os.path.getsize(hp), sz, "hits untouched when the repair log is torn")
    S.eq(sha256_file(hp), hs, "hits digest untouched when the repair log is torn")
    # 人工截到完整行后可以继续（这是"需人工处理"的边界，不是自动修复）
    open(os.path.join(d, "recovery_repairs.log"), "w", encoding="utf-8").write("")
    r = run(cmd(d))
    S.eq(r.returncode, 0, "after manual cleanup the run proceeds")


def t27_launcher_selftest():
    head("t27_launcher_selftest")
    r = run([sys.executable, LAUNCHER, "--selftest"])
    S.eq(r.returncode, 0, "launcher selftest rc")
    S.check("failed=0" in r.stdout, "launcher selftest reports no failure")
    S.check(os.path.exists(LAUNCHER), "launcher file exists")
    src = open(LAUNCHER, encoding="utf-8").read()
    S.check("subprocess.run(argv" in src, "launcher invokes the binary with an argv array, not a shell string")
    S.check("shell=True" not in src, "launcher never uses shell=True")


def t28_launcher_end_to_end():
    head("t28_launcher_end_to_end")
    d = fresh("t28")
    pf = os.path.join(d, "prereg_fixture.json")
    params = {"k": K, "m": M, "nbytes": NBYTES, "target_hex": TARGET, "salt_hex": SALT,
              "hash_budget": 255 * M + 1, "batches": 255, "hash_remainder": 1,
              "seg_len": 64, "wave": 64, "cap": CAP}
    json.dump({"status": "TEST_FIXTURE", "execution_approved": False,
               "frozen_params": params, "platform": {"offload_arch": "gfx936"}},
              open(pf, "w"), ensure_ascii=False)
    rec = os.path.join(d, "launcher_run.json")
    ck = os.path.join(d, "ckpt_run")
    # 255 batch / 64 段长 = 4 段；给满 4 段才算完成，与 --max-segments 的语义一致
    args = [sys.executable, LAUNCHER, "--prereg", pf, "--binary", BIN, "--ckpt", ck,
            "--max-segments", "4", "--record", rec, "--synthetic-fixture"]
    r = run(args)
    S.eq(r.returncode, 0, "fixture-mode launcher rc")
    # 合成夹具会真的跑二进制（因此会写检查点），但必须标注为 synthetic_unbound
    c0 = json.load(open(os.path.join(ck, "ckpt.json")))
    S.eq(c0["params"]["binding_mode"], "synthetic_unbound", "fixture checkpoint is marked synthetic")
    S.eq(c0["params"]["k"], K, "fixture checkpoint k comes from the prereg")
    rr = json.load(open(rec))
    S.eq(rr["exit_code"], 0, "run record exit_code")
    S.eq(rr["mode"], "synthetic_fixture", "run record mode")
    S.eq(rr["prereg_sha256"], sha256_file(pf), "run record prereg digest")
    S.eq(rr["binary_sha256"], sha256_file(BIN), "run record binary digest")
    S.eq(len(rr["launcher_sha256"]), 64, "run record launcher digest")
    S.eq(rr["params"]["batches"], 255, "run record params come from prereg")
    S.eq(rr["argv"][0], BIN, "argv[0] is the binary, no shell string")
    S.check("--k" in rr["argv"] and rr["argv"][rr["argv"].index("--k") + 1] == str(K), "argv carries prereg k")
    # ⓪ --max-segments 截断时子进程退出 6：启动器记"部分完成"，返回 7，不得当成完成或失败
    rec2 = os.path.join(d, "launcher_run_trunc.json")
    ck2 = os.path.join(d, "ckpt_trunc")
    r = run([sys.executable, LAUNCHER, "--prereg", pf, "--binary", BIN, "--ckpt", ck2,
             "--max-segments", "2", "--record", rec2, "--synthetic-fixture"])
    S.eq(r.returncode, 7, "truncated child reported as partial completion (rc 7)")
    S.check("PARTIAL_PAUSED" in r.stderr, "reason PARTIAL_PAUSED")
    rr2 = json.load(open(rec2))
    S.eq(rr2["status"], "PARTIAL_PAUSED", "run record status PARTIAL_PAUSED")
    S.eq(rr2["exit_code"], 6, "run record keeps the child exit code 6 (not complete)")
    S.eq(rr2["max_segments"], 2, "run record keeps max_segments")
    S.check("NOT finished" in rr2.get("note", "") or "not finished" in rr2.get("note", ""),
            "run record states the experiment is not finished")
    # ① formal 模式拒绝未冻结的预注册
    r = run([sys.executable, LAUNCHER, "--prereg", pf, "--binary", BIN, "--ckpt", os.path.join(d, "c2"),
             "--expect-prereg-sha256", sha256_file(pf), "--expect-binary-sha256", sha256_file(BIN)])
    S.eq(r.returncode, 2, "formal mode refuses TEST_FIXTURE prereg")
    S.check("REFUSED_PREREG_NOT_FROZEN" in r.stderr, "reason REFUSED_PREREG_NOT_FROZEN")
    # ② 命令行覆盖实验参数
    r = run([sys.executable, LAUNCHER, "--prereg", pf, "--binary", BIN, "--ckpt", os.path.join(d, "c3"),
             "--k", "40", "--synthetic-fixture"])
    S.eq(r.returncode, 2, "experiment parameter override refused")
    S.check("REFUSED_PARAM_OVERRIDE" in r.stderr, "reason REFUSED_PARAM_OVERRIDE")
    # ③ 预注册摘要不符
    r = run([sys.executable, LAUNCHER, "--prereg", pf, "--binary", BIN, "--ckpt", os.path.join(d, "c4"),
             "--expect-prereg-sha256", "0" * 64, "--synthetic-fixture"])
    S.eq(r.returncode, 3, "prereg digest mismatch rc")
    S.check("REFUSED_PREREG_MISMATCH" in r.stderr, "reason REFUSED_PREREG_MISMATCH")
    # ④ 预算关系被破坏（改 batches 而不改 budget）
    bad = os.path.join(d, "prereg_bad.json")
    p2 = dict(params); p2["batches"] = 254
    json.dump({"status": "TEST_FIXTURE", "execution_approved": False, "frozen_params": p2},
              open(bad, "w"))
    r = run([sys.executable, LAUNCHER, "--prereg", bad, "--binary", BIN, "--ckpt", os.path.join(d, "c5"),
             "--synthetic-fixture"])
    S.eq(r.returncode, 2, "budget relation violation rc")
    S.check("REFUSED_PREREG_BUDGET" in r.stderr, "reason REFUSED_PREREG_BUDGET")


def hsa_uuid_from_hip(hip_hex):
    """扫描器自报的 32 位字节 hex → rocminfo 的 "Uuid:" 形式（带 "GPU-" 前缀）。

    实测 DTK 26.04 的 hipUUID 16 字节装的是 ASCII 文本，故 rocminfo 侧为 "GPU-"+16 位 hex；
    若是二进制 UUID，则按 8-4-4-4-12 分组。两种都按已声明格式产出，不做猜测或补零。
    """
    if not isinstance(hip_hex, str) or len(hip_hex) != 32:
        return None
    if any(c not in "0123456789abcdef" for c in hip_hex.lower()):
        return None
    b = bytes.fromhex(hip_hex)
    if all(chr(c) in "0123456789abcdef" for c in b):
        return "GPU-" + b.decode("ascii")
    h = hip_hex.lower()
    return "GPU-%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def t29_launcher_binding_gates():
    head("t29_launcher_binding_gates")
    d = fresh("t29")
    src = os.path.normpath(os.path.join(HERE, "..", "s5_budget_v3.cu"))
    attrs = os.path.join(d, "device_attrs.json")
    raw = os.path.join(d, "rocminfo.txt")
    # 正式路径要求 uuid_exact，夹具的 UUID 必须由被测二进制自报值反推：写死会随机器变化，
    # 留空会被 REFUSED_DEVICE_UUID_FORMAT 直接拒绝（旧版夹具正是留空，故首项 dry-run 不可能通过）。
    st = run([BIN, "--print-device"])
    try:
        ident0 = json.loads(st.stdout.strip().splitlines()[-1]) if st.returncode == 0 else {}
    except Exception:
        ident0 = {}
    hsa_uuid = hsa_uuid_from_hip(ident0.get("uuid"))
    if not S.check(hsa_uuid is not None, "t29 derives an HSA uuid from the scanner"):
        print("    SKIP t29: 无可用设备 UUID，正式路径无法满足 uuid_exact")
        return
    open(raw, "w").write("Agent 2\n  Name: gfx936\n  Device Type: GPU\n  Uuid: %s\n" % hsa_uuid)
    cols = sha256_file(COLLECTOR)
    json.dump({"schema": "s5-device-attrs/1", "mode": "on_device",
               "collected_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "host": socket.gethostname(),
               "collector": {"version": "s5-device-attrs/1.0",
                             "path": COLLECTOR, "sha256": cols},
               "tool": {"name": "rocminfo", "version": "stub", "command": "rocminfo"},
               "tool_output": {"path": raw, "sha256": sha256_file(raw),
                               "bytes": os.path.getsize(raw)},
               "devices": [{"index": 0, "offload_arch": "gfx936", "name": "gfx936",
                            "uuid": hsa_uuid}],
               "selected_index": 0, "offload_arch": "gfx936", "device_count": 1,
               "device_identity_scope": "arch_and_uuid_lists_only",
               "note": "test stub：仅验证比较逻辑；正式运行须由受审采集器现场产出"},
              open(attrs, "w"), ensure_ascii=False)

    params = {"k": K, "m": M, "nbytes": NBYTES, "target_hex": TARGET, "salt_hex": SALT,
              "hash_budget": 255 * M + 1, "batches": 255, "hash_remainder": 1,
              "seg_len": 64, "wave": 64, "cap": CAP, "segmented_pause_allowed": True}
    doc = {"status": "FROZEN", "execution_approved": True, "frozen_params": params,
           "device_policy": {"approved_collector_sha256": [cols],
                             "max_attr_age_seconds": 3600},
           "platform": {"offload_arch": "gfx936"},
           "binding": {"binary_sha256": sha256_file(BIN), "source_sha256": sha256_file(src),
                       "launcher_sha256": sha256_file(LAUNCHER)}}
    pf = os.path.join(d, "prereg_frozen.json")
    json.dump(doc, open(pf, "w"), ensure_ascii=False)

    n = [0]

    def nrec():
        n[0] += 1
        return os.path.join(d, "rec%d.json" % n[0])

    def go(rec=None, extra=None, drop=(), mutate=None, attrs_path=None):
        dd = json.loads(json.dumps(doc))
        if mutate:
            mutate(dd)
        p2 = os.path.join(d, "prereg_var%d.json" % (n[0] + 100))
        json.dump(dd, open(p2, "w"), ensure_ascii=False)
        args = [sys.executable, LAUNCHER, "--prereg", p2, "--binary", BIN,
                "--ckpt", os.path.join(d, "ck"), "--expect-prereg-sha256", sha256_file(p2),
                "--record", rec or nrec(), "--dry-run",
                "--expect-collector-sha256", cols]
        for k in ("--source", "--device-attrs"):
            if k not in drop:
                args += [k, src if k == "--source" else (attrs_path or attrs)]
        if extra:
            args += extra
        return run(args)

    r = go()
    S.eq(r.returncode, 0, "full binding dry-run rc")
    rec0 = json.load(open(os.path.join(d, "rec1.json")))
    S.eq(rec0["status"], "DRY_RUN", "dry-run record status")
    S.eq(rec0["binding_notes"]["offload_arch"], "gfx936", "device attrs drive the arch check")
    S.eq(rec0["launcher_sha256"], sha256_file(LAUNCHER), "record carries the launcher digest")

    r = go(mutate=lambda x: x.update(platform={}))
    S.eq(r.returncode, 2, "empty platform refused")
    S.check("REFUSED_PLATFORM_BINDING" in r.stderr, "reason REFUSED_PLATFORM_BINDING")

    r = go(mutate=lambda x: x.update(binding={}))
    S.eq(r.returncode, 2, "empty binding refused")
    S.check("REFUSED_BINARY_BINDING" in r.stderr, "reason REFUSED_BINARY_BINDING")

    r = go(drop=("--source",))
    S.eq(r.returncode, 2, "omitting --source is refused (no silent skip)")
    S.check("REFUSED_SOURCE_BINDING" in r.stderr, "reason REFUSED_SOURCE_BINDING")

    r = go(drop=("--device-attrs",))
    S.eq(r.returncode, 2, "omitting --device-attrs is refused")
    S.check("REFUSED_PLATFORM_UNVERIFIED" in r.stderr, "reason REFUSED_PLATFORM_UNVERIFIED")

    r = go(mutate=lambda x: x["binding"].update(launcher_sha256="9" * 64))
    S.eq(r.returncode, 3, "launcher digest mismatch refused")
    S.check("REFUSED_LAUNCHER_MISMATCH" in r.stderr, "reason REFUSED_LAUNCHER_MISMATCH")

    recx = os.path.join(d, "rec_exists.json")
    open(recx, "w").write("{}\n")
    r = go(rec=recx)
    S.eq(r.returncode, 2, "existing record is not overwritten")
    S.check("REFUSED_RECORD_EXISTS" in r.stderr, "reason REFUSED_RECORD_EXISTS")

    r = go(mutate=lambda x: x["frozen_params"].pop("wave"))
    S.eq(r.returncode, 2, "missing wave refused without default")
    S.check("REFUSED_PREREG_FIELD" in r.stderr, "reason REFUSED_PREREG_FIELD")

    r = go(mutate=lambda x: x["frozen_params"].update(hash_budget=255 * M, hash_remainder=0))
    S.eq(r.returncode, 0, "zero remainder is legal")

    r = go(mutate=lambda x: x["frozen_params"].pop("segmented_pause_allowed"),
           extra=["--max-segments", "2"])
    S.eq(r.returncode, 2, "pause without prereg permission refused")
    S.check("REFUSED_PAUSE_NOT_ALLOWED" in r.stderr, "reason REFUSED_PAUSE_NOT_ALLOWED")

    # 参数范围与扫描器 CLI 一致：启动器不得先放行、再由子进程拒绝
    r = go(mutate=lambda x: x["frozen_params"].update(k=257, nbytes=257))
    S.eq(r.returncode, 2, "k above scanner range refused by launcher")
    S.check("REFUSED_PREREG_FIELD" in r.stderr, "reason REFUSED_PREREG_FIELD (k)")

    r = go(mutate=lambda x: x["frozen_params"].update(nbytes=9))
    S.eq(r.returncode, 2, "nbytes above scanner range refused by launcher")

    # --max-segments 严格整数与 uint64 上界：不得抛未处理异常
    r = go(extra=["--max-segments", "abc"])
    S.eq(r.returncode, 2, "non-integer --max-segments refused")
    S.check("REFUSED_ARGUMENT" in r.stderr and "Traceback" not in r.stderr,
            "non-integer --max-segments has a clean refusal")
    r = go(extra=["--max-segments", "18446744073709551616"])
    S.eq(r.returncode, 2, "--max-segments above uint64 refused")

    # 设备属性必须是受审采集器产物：手写单字段不接受
    hand = os.path.join(d, "attrs_handwritten.json")
    json.dump({"offload_arch": "gfx936"}, open(hand, "w"))
    r = go(attrs_path=hand)
    S.eq(r.returncode, 2, "hand-written device attrs refused")
    S.check("REFUSED_DEVICE_ATTRS_INCOMPLETE" in r.stderr,
            "reason REFUSED_DEVICE_ATTRS_INCOMPLETE")

    # 离线解析产物不得进入 formal 路径
    off = dict(json.load(open(attrs)))
    off["mode"] = "offline_from_file"
    offp = os.path.join(d, "attrs_offline.json")
    json.dump(off, open(offp, "w"), ensure_ascii=False)
    r = go(attrs_path=offp)
    S.eq(r.returncode, 2, "offline collector output refused")
    S.check("REFUSED_DEVICE_ATTRS_MODE" in r.stderr, "reason REFUSED_DEVICE_ATTRS_MODE")

    # 采集器身份未钉住 / 与获准哈希不符
    r = go(extra=["--expect-collector-sha256", ""])
    S.eq(r.returncode, 2, "collector digest not pinned refused")
    S.check("REFUSED_COLLECTOR_UNPINNED" in r.stderr, "reason REFUSED_COLLECTOR_UNPINNED")
    r = go(extra=["--expect-collector-sha256", "a" * 64])
    S.eq(r.returncode, 2, "collector outside the approved list refused")
    S.check("REFUSED_COLLECTOR_NOT_APPROVED" in r.stderr,
            "reason REFUSED_COLLECTOR_NOT_APPROVED")

    # 采集时间：格式与有效期
    bad = dict(json.load(open(attrs)))
    bad["collected_utc"] = "not-a-date"
    badp = os.path.join(d, "attrs_badtime.json")
    json.dump(bad, open(badp, "w"), ensure_ascii=False)
    r = go(attrs_path=badp)
    S.eq(r.returncode, 2, "malformed collected_utc refused")
    S.check("REFUSED_DEVICE_ATTRS_TIME" in r.stderr, "reason REFUSED_DEVICE_ATTRS_TIME")
    stale = dict(json.load(open(attrs)))
    stale["collected_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                           time.gmtime(time.time() - 3 * 3600))
    stalep = os.path.join(d, "attrs_stale.json")
    json.dump(stale, open(stalep, "w"), ensure_ascii=False)
    r = go(attrs_path=stalep)
    S.eq(r.returncode, 2, "stale device evidence refused")
    S.check("REFUSED_DEVICE_ATTRS_STALE" in r.stderr, "reason REFUSED_DEVICE_ATTRS_STALE")

    # 单 GPU 约束：选定设备必须是扫描器实际使用的 device 0
    two = dict(json.load(open(attrs)))
    two["devices"] = [{"index": 0, "offload_arch": "gfx936"},
                      {"index": 1, "offload_arch": "gfx936"}]
    two["selected_index"] = 1
    two["device_count"] = 2
    twop = os.path.join(d, "attrs_twodev.json")
    json.dump(two, open(twop, "w"), ensure_ascii=False)
    r = go(attrs_path=twop)
    S.eq(r.returncode, 2, "non-scanning device selection refused")
    S.check("REFUSED_DEVICE_SELECTION" in r.stderr, "reason REFUSED_DEVICE_SELECTION")

    # 设备清单必须能由原文独立复算
    fake = dict(json.load(open(attrs)))
    fake["devices"] = [{"index": 0, "offload_arch": "gfx942"}]
    fake["offload_arch"] = "gfx942"
    fakep = os.path.join(d, "attrs_forged_arch.json")
    json.dump(fake, open(fakep, "w"), ensure_ascii=False)
    r = go(attrs_path=fakep)
    S.eq(r.returncode, 2, "arch not reproducible from raw refused")
    S.check("REFUSED_DEVICE_ATTRS_FROM_RAW" in r.stderr, "reason REFUSED_DEVICE_ATTRS_FROM_RAW")

    # 设备证据策略来自预注册：命令行只能匹配、只能缩短
    r = go(mutate=lambda x: x.pop("device_policy"))
    S.eq(r.returncode, 2, "missing device_policy refused")
    S.check("REFUSED_DEVICE_POLICY_MISSING" in r.stderr,
            "reason REFUSED_DEVICE_POLICY_MISSING")
    r = go(mutate=lambda x: x["device_policy"].update(
        approved_collector_sha256=["b" * 64]))
    S.eq(r.returncode, 2, "collector not in prereg approved list refused")
    S.check("REFUSED_COLLECTOR_NOT_APPROVED" in r.stderr,
            "reason REFUSED_COLLECTOR_NOT_APPROVED")
    r = go(extra=["--max-attr-age", "86400"])
    S.eq(r.returncode, 2, "--max-attr-age above prereg policy refused")
    S.check("REFUSED_ATTR_AGE_INCREASE" in r.stderr, "reason REFUSED_ATTR_AGE_INCREASE")
    r = go(extra=["--max-attr-age", "600"])
    S.eq(r.returncode, 0, "shorter --max-attr-age accepted")
    rec_age = json.load(open(os.path.join(d, "rec%d.json" % n[0])))
    S.eq(rec_age["binding_notes"]["effective_max_attr_age_seconds"], 600,
         "effective age recorded")
    S.eq(rec_age["binding_notes"]["policy_max_attr_age_seconds"], 3600, "policy age recorded")

    # 设备身份只到架构+UUID 列表，不得声明更强的核验
    uu = dict(json.load(open(attrs)))
    uu["devices"] = [{"index": 0, "offload_arch": "gfx936", "uuid": "GPU-invented"}]
    uup = os.path.join(d, "attrs_uuid.json")
    json.dump(uu, open(uup, "w"), ensure_ascii=False)
    r = go(attrs_path=uup)
    S.eq(r.returncode, 2, "uuid not reproducible from raw refused")
    S.check("REFUSED_DEVICE_ATTRS_UUID_FROM_RAW" in r.stderr,
            "reason REFUSED_DEVICE_ATTRS_UUID_FROM_RAW")
    sc = dict(json.load(open(attrs)))
    sc["device_identity_scope"] = "device_identity_verified"
    scp = os.path.join(d, "attrs_scope.json")
    json.dump(sc, open(scp, "w"), ensure_ascii=False)
    r = go(attrs_path=scp)
    S.eq(r.returncode, 2, "identity scope overclaim refused")
    S.check("REFUSED_DEVICE_ATTRS_SCOPE" in r.stderr, "reason REFUSED_DEVICE_ATTRS_SCOPE")


def t30_control_char_path_roundtrip():
    head("t30_control_char_path_roundtrip")
    base = os.path.join(WORK, "t30")
    os.makedirs(base, exist_ok=True)
    d = os.path.join(base, "ctl\x01dir")
    os.makedirs(d, exist_ok=True)
    _torn_state(d)
    r = run(cmd(d))
    S.eq(r.returncode, 0, "control-char path: repair run rc")
    raw = open(os.path.join(d, "recovery_repairs.log"), encoding="utf-8").read()
    S.check("\\u0001" in raw, "control char is escaped as \\u0001 (same as j_quote output)")
    reps = [json.loads(x) for x in raw.splitlines() if x.strip()]
    S.eq(len(reps), 1, "control-char path: one repair event parses")
    saved = reps[0]["torn_saved"]
    S.check(os.path.exists(saved), "binary reads back its own \\u-escaped path")
    S.eq(os.path.getsize(saved), len('{"utc":"2026-12-10T00:00:00Z","event":"quarantine_tail","prefix_bytes":0,'),
         "control-char path: fragment size preserved")




def t31_device_binding():
    head("t31_device_binding")
    # R-21：设备身份与可见性配置进入检查点绑定；换卡/换配置续跑必须拒绝。
    # --print-device 只查询、不落盘：调用前后目录内容不变。
    d0 = fresh("t31a")
    before = sorted(os.listdir(d0))
    r = run([BIN, "--print-device"])
    S.eq(r.returncode, 0, "print-device rc=0")
    try:
        ident = json.loads(r.stdout.strip())
    except Exception:
        ident = {}
    S.eq(ident.get("schema"), "s5-device-identity/1", "print-device schema")
    S.check(isinstance(ident.get("arch"), str) and ident.get("arch"), "print-device arch present")
    S.check(ident.get("uuid") is None or (isinstance(ident.get("uuid"), str)
                                          and len(ident["uuid"]) == 32),
            "print-device uuid is 32-hex or null")
    S.check(isinstance(ident.get("exe_sha256"), str) and len(ident["exe_sha256"]) == 64,
            "print-device carries exe sha")
    S.eq(sorted(os.listdir(d0)), before, "print-device wrote nothing")

    # ① 预期架构不符：拒绝，且不建检查点
    d1 = fresh("t31b")
    r = run(cmd(d1, extra=["--expect-device-arch", "gfx000",
                           "--expect-device-uuid", "aa" * 16]))
    S.eq(r.returncode, 4, "arch mismatch rc")
    S.check("REFUSED_DEVICE_IDENTITY_MISMATCH" in r.stderr, "arch mismatch reason")
    S.check(not os.path.exists(os.path.join(d1, "ckpt.json")), "no ckpt on arch mismatch")

    # ② 预期 UUID 不符
    d2 = fresh("t31c")
    arch = ident.get("arch") or "gfx936"
    r = run(cmd(d2, extra=["--expect-device-arch", arch,
                           "--expect-device-uuid", "aa" * 16]))
    S.eq(r.returncode, 4, "uuid mismatch rc")
    S.check("REFUSED_DEVICE_IDENTITY_MISMATCH" in r.stderr, "uuid mismatch reason")

    # ③ UUID 格式非法：参数层拒绝
    d3 = fresh("t31d")
    r = run(cmd(d3, extra=["--expect-device-arch", arch,
                           "--expect-device-uuid", "GPU-short"]))
    S.eq(r.returncode, 2, "malformed uuid rc")
    S.check("REFUSED_DEVICE_UUID_FORMAT" in r.stderr, "malformed uuid reason")

    # ④ 正常跑一段后用"另一张卡的 UUID"续跑：检查点绑定必须拦下
    d4 = fresh("t31e")
    r = run(cmd(d4, extra=["--max-segments", "1"]))
    S.eq(r.returncode, 6, "first segment paused rc=6")
    c = ckpt(d4)
    bound_uuid = (c.get("params") or {}).get("device_uuid")
    S.check(isinstance(bound_uuid, str) and bound_uuid, "ckpt binds a device uuid")
    other = "bb" * 16 if bound_uuid != "bb" * 16 else "cc" * 16
    r = run(cmd(d4, extra=["--expect-device-arch", arch,
                           "--expect-device-uuid", other]))
    S.eq(r.returncode, 4, "resume with other uuid rc")
    S.check("REFUSED_DEVICE_BINDING_MISMATCH" in r.stderr, "resume with other uuid reason")

    # ⑤ 可见性配置改变后续跑：同样拒绝（未设置 vs 显式 "0"）
    d5 = fresh("t31f")
    r = run(cmd(d5, extra=["--max-segments", "1"]), env={"HIP_VISIBLE_DEVICES": None})
    S.eq(r.returncode, 6, "paused without HIP_VISIBLE_DEVICES")
    r = run(cmd(d5, extra=["--expect-device-arch", arch,
                           "--expect-device-uuid", ckpt(d5)["params"]["device_uuid"]]),
            env={"HIP_VISIBLE_DEVICES": "0"})
    S.eq(r.returncode, 4, "resume with changed visibility rc")
    S.check("REFUSED_DEVICE_BINDING_MISMATCH" in r.stderr, "changed visibility reason")


def main():
    if os.path.exists(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    print("[env] host=%s python=%s" % (socket.gethostname(), sys.version.split()[0]))
    print("[env] v3_binary=%s sha256=%s" % (BIN, sha256_file(BIN)))
    print("[env] v2_binary=%s sha256=%s" % (V2, sha256_file(V2) if os.path.exists(V2) else "missing"))
    print("[env] fixture=%s hits=%s" % (os.path.join(HERE, "fixtures.json"), REF))
    tests = [t0_selftest, t1_reference, t2_segmentation, t3_prefix_growth, t4_quarantine_and_idempotency,
             t5_prefix_corruption, t6_param_mismatch, t7_binary_binding, t8_cap, t9_single_writer,
             t10_v2_v3_equivalence, t11_structure_edges, t12_ckpt_tamper, t13_start_without_ckpt,
             t14_kill_resume, t15_cap_global_scope, t16_lower_bound_persists,
             t17_first_segment_interrupt, t18_recovery_log_torn, t19_recovery_log_corrupt,
             t20_planned_overflow_and_parse, t21_recovery_log_io_error, t22_strict_json,
             t23_torn_without_pending_tail, t24_repair_event_paths, t25_ckpt_semantics,
             t26_repair_log_torn, t27_launcher_selftest, t28_launcher_end_to_end,
             t29_launcher_binding_gates, t30_control_char_path_roundtrip,
             t31_device_binding]
    for t in tests:
        n0, f0 = S.n, S.fail
        try:
            t()
        except Exception as e:  # noqa: BLE001
            S.check(False, "%s raised %s: %s" % (t.__name__, type(e).__name__, e))
        print("[%s] %s asserts=%d" % (t.__name__, "PASS" if S.fail == f0 else "FAIL", S.n - n0))
    print("\n[summary] tests=%d asserts=%d failed=%d skipped=%d"
          % (len(tests), S.n, S.fail, S.skips))
    for d in S.details:
        print("  - %s" % d)
    print("[verdict] %s" % ("PASS" if S.fail == 0 else "FAIL"))
    return 0 if S.fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())