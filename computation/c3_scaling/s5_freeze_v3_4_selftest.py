#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s5_freeze_v3_4_selftest.py — v3.4 冻结工具的自检

定位：这是 v3_4 的自检脚本（v3_3 自检的逐字副本，仅换被检对象），不是事务实现的通过证明。它检查的是"工具在
明确违规的输入上是否稳定地拒绝、在合法输入上是否给出预期状态"，全部在
临时目录里进行，不触碰项目 results/，不执行任何真实冻结。

运行：python3 s5_freeze_v3_4_selftest.py [-v]
退出码：0 全部通过；1 有失败。
"""

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "s5_freeze_v3_4.py")
TMP = tempfile.mkdtemp(prefix="s5v33_self_")
VERBOSE = "-v" in sys.argv[1:]
FAILED = []
PASSED = []

spec = importlib.util.spec_from_file_location("v33", TOOL)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

MAN_BYTES = b"EEEE  results/e\n"
HASHES = {"prereg_sha256": "a" * 64, "tool_sha256": "b" * 64,
          "seq2_seal_sha256": m.SEQ2_SEAL_SHA256,
          "lifecycle_evidence_sha256": "c" * 64}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def root(tag):
    """临时工作根：results/ 空目录 + 工具副本（锚定行的 tool_sha256 要对得上）。"""
    d = os.path.join(TMP, tag)
    os.makedirs(os.path.join(d, "results"))
    shutil.copy2(TOOL, os.path.join(d, m.TOOL_NAME))
    return d


def cli(d, *args):
    p = subprocess.run([sys.executable, TOOL] + list(args),
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def write_intent(d, candidate=None, when=None):
    rec = m.build_intent("freeze", m.DIR_CLEAN, when or m.now_utc(),
                         candidate, None, HASHES)
    with io.open(os.path.join(d, "results", m.INTENT_NAME), "ab") as fh:
        fh.write(m.canon_bytes(rec) + b"\n")
    return rec["txn_id"]


def write_binding(d, txn, candidate, when=None):
    rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": txn,
           "candidate_seal_sha256": candidate,
           "bound_at_utc": when or m.now_utc()}
    with io.open(os.path.join(d, "results", m.BINDING_NAME), "ab") as fh:
        fh.write(m.canon_bytes(rec) + b"\n")
    return rec


def seal_fixture(d):
    """意图 + manifest + 可重建锚定行的 SEAL + 绑定，得到 AFTER_SEAL。"""
    txn = write_intent(d)
    with io.open(os.path.join(d, m.MANIFEST_REL), "wb") as fh:
        fh.write(MAN_BYTES)
    seal = {"sequence": 3, "frozen_at_utc": m.now_utc(),
            "manifest_sha256": sha(MAN_BYTES), "prereg_sha256": "a" * 64,
            "tool": {"sha256": sha(io.open(os.path.join(d, m.TOOL_NAME), "rb").read())},
            "rehearsal": False,
            "lifecycle_gate": {"evidence_sha256": "c" * 64,
                               "verified_at_utc": m.now_utc()}}
    raw = m.canon_bytes(seal) + b"\n"
    with io.open(os.path.join(d, m.SEAL_REL), "wb") as fh:
        fh.write(raw)
    write_binding(d, txn, sha(raw))
    return txn, seal, sha(raw)


def anchor_of(frozen, **over):
    seal = {"sequence": 3, "frozen_at_utc": frozen,
            "manifest_sha256": "a" * 64, "prereg_sha256": "a" * 64,
            "tool": {"sha256": "b" * 64}, "rehearsal": False,
            "lifecycle_gate": {"evidence_sha256": "c" * 64,
                               "verified_at_utc": frozen}}
    rec = m.build_anchor_record(seal, "d" * 64)
    rec.update(over)
    return rec


def with_lock(d):
    chain = m.RootChain(d)
    lock = m.DirLock(chain, exclusive=True)
    fd = chain.open_dir(m.RES_DIR)
    lock.acquire()
    return chain, lock, fd


def close(lock, fd):
    os.close(fd)
    lock.release()


def expect_refused(fn, reason):
    try:
        fn()
    except m.Refused as exc:
        assert exc.reason == reason, "理由码 %s != 期望 %s（%s）" % (
            exc.reason, reason, exc.detail)
        return
    raise AssertionError("未拒绝，期望 %s" % (reason,))


# --------------------------------------------------------------------------
# 案例
# --------------------------------------------------------------------------

def s01_cli_requires_subcommand():
    rc, out = cli(root("s01"))
    assert rc == 2, "无子命令退出码 %d" % (rc,)


def s02_top_level_root_rejected():
    d = root("s02")
    rc, out = cli(d, "--root", d, "status")
    assert rc == 2, "顶层 --root 写法应被拒绝，实际 %d" % (rc,)


def s03_status_clean():
    d = root("s03")
    rc, out = cli(d, "status", "--root", d)
    assert rc == 0 and "directory=CLEAN" in out and "active_state=NONE" in out, out
    assert "NO_ANCHOR_RECORD" in out, out


def s04_commit_needs_txn_id():
    d = root("s04")
    rc, out = cli(d, "commit", "--root", d, "--expected-seal-sha256", "a" * 64)
    # 参数类拒绝走 EXIT_USAGE(2)，不是 EXIT_REFUSED(4)
    assert rc == 2 and "REFUSED_TXN_ID_MISSING" in out, out


def s05_bind_needs_candidate():
    d = root("s05")
    rc, out = cli(d, "bind-seal", "--root", d, "--txn-id", "a" * 64)
    assert rc == 2 and "REFUSED_EXTERNAL_HASH_MISSING" in out, out


def s06_commit_needs_external_hash():
    d = root("s06")
    rc, out = cli(d, "commit", "--root", d, "--txn-id", "a" * 64)
    assert rc == 2 and "REFUSED_EXTERNAL_HASH_MISSING" in out, out


def s07_hex_param_rules():
    expect_refused(lambda: m.require_param_hex64("A" * 64, "x"),
                   "REFUSED_PARAM_FORMAT")
    expect_refused(lambda: m.require_param_hex64("a" * 63, "x"),
                   "REFUSED_PARAM_FORMAT")
    assert m.require_param_hex64("a" * 64, "x") == "a" * 64


def s08_strict_loads_rejects_dup_keys():
    try:
        m.strict_loads('{"a": 1, "a": 2}', "t")
    except ValueError:
        return
    raise AssertionError("重复键未被拒绝")


def s09_results_missing():
    d = tempfile.mkdtemp(prefix="s5v33_nores_")
    rc, out = cli(d, "status", "--root", d)
    assert rc != 0 and ("REFUSED" in out or "UNDETERMINED" in out), out


def s10_intent_log_symlink_rejected():
    d = root("s10")
    outside = os.path.join(TMP, "outside_intent.jsonl")
    io.open(outside, "w", encoding="utf-8").write("")
    os.symlink(outside, os.path.join(d, "results", m.INTENT_NAME))
    rc, out = cli(d, "status", "--root", d)
    assert rc != 0 and "REFUSED_PATH_UNSAFE" in out, out


def s11_intent_log_hardlink_rejected():
    d = root("s11")
    real = os.path.join(d, "results", m.INTENT_NAME)
    io.open(real, "w", encoding="utf-8").write("")
    os.link(real, os.path.join(TMP, "hardlinked_intent.jsonl"))
    rc, out = cli(d, "status", "--root", d)
    assert rc != 0 and "REFUSED_PATH_UNSAFE" in out, out


def s12_terminal_out_of_order_rejected():
    d = root("s12")
    txn = write_intent(d)
    term = dict(m.build_terminal(m.KIND_ABANDONED, txn, m.ST_INTENT_ONLY,
                                 None, None, None, None, None))
    term["written_at_utc"] = m.now_utc()
    path = os.path.join(d, "results", m.TERMINAL_NAME)
    with io.open(path, "ab") as fh:
        fh.write(m.canon_bytes(term) + b"\n")
    older = dict(term)
    older["txn_id"] = "f" * 64
    older["written_at_utc"] = "2020-01-01T00:00:00+00:00"
    with io.open(path, "ab") as fh:
        fh.write(m.canon_bytes(older) + b"\n")
    rc, out = cli(d, "status", "--root", d)
    assert rc != 0 and "日志顺序被破坏" in out, out


def s13_binding_duplicate_candidate_rejected():
    d = root("s13")
    a = write_intent(d)
    b = write_intent(d)
    write_binding(d, a, "5" * 64)
    write_binding(d, b, "5" * 64)
    rc, out = cli(d, "status", "--root", d)
    assert rc == 4 and "REFUSED_INTENT_AMBIGUOUS" in out, out


def s14_anchor_trailing_newline_required():
    d = root("s14")
    with io.open(os.path.join(d, m.ANCHOR_REL), "wb") as fh:
        fh.write(m.canon_bytes(anchor_of("2026-12-08T00:00:00+00:00")))
    rc, out = cli(d, "status", "--root", d)
    assert rc != 0 and "末尾没有换行" in out, out


def s15_append_anchor_rejects_noncanonical():
    d = root("s15")
    chain, lock, fd = with_lock(d)
    try:
        rec = anchor_of("2026-12-08T00:00:00+00:00")
        loose = json.dumps(rec, ensure_ascii=False).encode("utf-8") + b"\n"
        expect_refused(lambda: m.append_anchor_line(fd, loose, lock),
                       "REFUSED_INCONSISTENT")
        assert not os.path.exists(os.path.join(d, m.ANCHOR_REL))
    finally:
        close(lock, fd)


def s16_append_anchor_rejects_bad_hex():
    d = root("s16")
    chain, lock, fd = with_lock(d)
    try:
        expect_refused(
            lambda: m.append_anchor_line(
                fd, m.canon_bytes(anchor_of("2026-12-08T00:00:00+00:00",
                                            seal_sha256="XYZ")) + b"\n", lock),
            "REFUSED_INCONSISTENT")
    finally:
        close(lock, fd)


def s17_append_anchor_rejects_time_backwards():
    d = root("s17")
    chain, lock, fd = with_lock(d)
    try:
        m.append_anchor_line(fd, m.canon_bytes(
            anchor_of("2026-12-08T00:00:00+00:00")) + b"\n", lock)
        expect_refused(
            lambda: m.append_anchor_line(fd, m.canon_bytes(
                anchor_of("2026-12-07T00:00:00+00:00")) + b"\n", lock),
            "REFUSED_INCONSISTENT")
        raw = io.open(os.path.join(d, m.ANCHOR_REL), "rb").read()
        assert raw.count(b"\n") == 1, "拒绝后仍写入了字节"
    finally:
        close(lock, fd)


def s18_append_anchor_accepts_equal_time():
    d = root("s18")
    chain, lock, fd = with_lock(d)
    try:
        line = m.canon_bytes(anchor_of("2026-12-08T00:00:00+00:00")) + b"\n"
        m.append_anchor_line(fd, line, lock)
        m.append_anchor_line(fd, line, lock)
        raw = io.open(os.path.join(d, m.ANCHOR_REL), "rb").read()
        assert raw.count(b"\n") == 2, "相等的冻结时间应被接受"
    finally:
        close(lock, fd)


def s19_append_binding_own_candidate_mismatch():
    d = root("s19")
    txn = write_intent(d, candidate="9" * 64)
    chain, lock, fd = with_lock(d)
    try:
        rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": txn,
               "candidate_seal_sha256": "8" * 64, "bound_at_utc": m.now_utc()}
        expect_refused(lambda: m.append_binding(fd, rec, lock),
                       "REFUSED_SEAL_INTENT_DIVERGED")
        assert not os.path.exists(os.path.join(d, "results", m.BINDING_NAME))
    finally:
        close(lock, fd)


def s20_append_binding_before_frozen():
    d = root("s20")
    txn = write_intent(d)
    chain, lock, fd = with_lock(d)
    try:
        rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": txn,
               "candidate_seal_sha256": "8" * 64,
               "bound_at_utc": "2020-01-01T00:00:00+00:00"}
        expect_refused(lambda: m.append_binding(fd, rec, lock),
                       "REFUSED_STATE_MISMATCH")
    finally:
        close(lock, fd)


def s21_append_binding_other_txn_candidate():
    d = root("s21")
    a = write_intent(d)
    write_intent(d, candidate="7" * 64)
    chain, lock, fd = with_lock(d)
    try:
        rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": a,
               "candidate_seal_sha256": "7" * 64, "bound_at_utc": m.now_utc()}
        expect_refused(lambda: m.append_binding(fd, rec, lock),
                       "REFUSED_INTENT_AMBIGUOUS")
    finally:
        close(lock, fd)


def s22_append_intent_backwards():
    d = root("s22")
    write_intent(d)
    chain, lock, fd = with_lock(d)
    try:
        rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), None, None, HASHES)
        # written_at_utc 由构造器取当前时间；这里改写后必须重算 txn_id，
        # 否则先是身份校验失败，测不到时间单调这一条。
        rec["written_at_utc"] = "2020-01-01T00:00:00+00:00"
        rec["txn_id"] = m._intent_identity(rec)
        expect_refused(lambda: m.append_intent(fd, rec, lock),
                       "REFUSED_INTENT_MALFORMED")
        raw = io.open(os.path.join(d, "results", m.INTENT_NAME), "rb").read()
        assert raw.count(b"\n") == 1
    finally:
        close(lock, fd)


def s23_terminal_candidate_sealed_equality():
    expect_refused(
        lambda: m.build_terminal(m.KIND_COMMITTED, "1" * 64, m.ST_AFTER_SEAL,
                                 "2" * 64, "3" * 64, "4" * 64, "5" * 64, None),
        "REFUSED_STATE_MISMATCH")
    rec = m.build_terminal(m.KIND_COMMITTED, "1" * 64, m.ST_AFTER_SEAL,
                           "2" * 64, "2" * 64, "4" * 64, "5" * 64, None)
    assert rec["candidate_seal_sha256"] == rec["sealed_sha256"]


def s24_abandoned_terminal_must_not_carry_seal():
    base = {"schema": m.TERMINAL_SCHEMA, "sequence": 3, "txn_id": "1" * 64,
            "kind": "ABANDONED", "prev_state": m.ST_INTENT_ONLY,
            "written_at_utc": m.now_utc(), "candidate_seal_sha256": "2" * 64,
            "sealed_sha256": None, "anchor_sha256": None,
            "manifest_sha256": None, "archived_manifest_rel": None}
    expect_refused(lambda: m.check_terminal_record(base, "t"),
                   "REFUSED_INTENT_MALFORMED")
    base["candidate_seal_sha256"] = None
    base["sealed_sha256"] = "2" * 64
    expect_refused(lambda: m.check_terminal_record(base, "t"),
                   "REFUSED_INTENT_MALFORMED")


def s25_status_after_seal():
    d = root("s25")
    txn, seal, seal_sha = seal_fixture(d)
    rc, out = cli(d, "status", "--root", d)
    assert rc == 0 and "active_state=AFTER_SEAL" in out, out
    assert txn[:12] in out, out


def s26_seal_replaced_after_binding():
    d = root("s26")
    txn, seal, seal_sha = seal_fixture(d)
    with io.open(os.path.join(d, m.SEAL_REL), "wb") as fh:
        fh.write(b'{"sequence": 3, "tampered": true}\n')
    rc, out = cli(d, "status", "--root", d)
    assert rc == 1 and "与磁盘 SEAL 实际哈希" in out, out


def s27_after_anchor_positive():
    d = root("s27")
    txn, seal, seal_sha = seal_fixture(d)
    with io.open(os.path.join(d, m.ANCHOR_REL), "ab") as fh:
        fh.write(m.canon_bytes(m.build_anchor_record(seal, seal_sha)) + b"\n")
    rc, out = cli(d, "status", "--root", d)
    assert rc == 0 and "active_state=AFTER_ANCHOR" in out, out


def s28_anchor_tampered_lifecycle():
    d = root("s28")
    txn, seal, seal_sha = seal_fixture(d)
    bad = m.build_anchor_record(seal, seal_sha)
    bad["lifecycle_verified_at_utc"] = "2020-01-01T00:00:00+00:00"
    with io.open(os.path.join(d, m.ANCHOR_REL), "ab") as fh:
        fh.write(m.canon_bytes(bad) + b"\n")
    rc, out = cli(d, "status", "--root", d)
    assert rc == 1 and "lifecycle_verified_at_utc" in out, out


def s29_abandon_forbidden_after_seal():
    d = root("s29")
    txn, seal, seal_sha = seal_fixture(d)
    rc, out = cli(d, "abandon", "--root", d, "--txn-id", txn)
    assert rc == 4 and "REFUSED_ABANDON_FORBIDDEN" in out, out
    assert not os.path.exists(os.path.join(d, "results", m.ARCHIVE_ROOT_REL))


def s30_bind_rejects_wrong_candidate():
    d = root("s30")
    txn, seal, seal_sha = seal_fixture(d, )
    rc, out = cli(d, "bind-seal", "--root", d, "--txn-id", txn,
                  "--candidate-seal-sha256", "e" * 64)
    assert rc == 4 and "REFUSED_EXTERNAL_HASH_MISMATCH" in out, out


def s31_bind_rejects_duplicate():
    d = root("s31")
    txn, seal, seal_sha = seal_fixture(d)
    rc, out = cli(d, "bind-seal", "--root", d, "--txn-id", txn,
                  "--candidate-seal-sha256", seal_sha)
    assert rc == 4 and "REFUSED_INTENT_AMBIGUOUS" in out, out


def s32_bind_ok_writes_one_record():
    d = root("s32")
    txn = write_intent(d)
    with io.open(os.path.join(d, m.MANIFEST_REL), "wb") as fh:
        fh.write(MAN_BYTES)
    seal = {"sequence": 3, "frozen_at_utc": m.now_utc(),
            "manifest_sha256": sha(MAN_BYTES), "prereg_sha256": "a" * 64,
            "tool": {"sha256": sha(io.open(os.path.join(d, m.TOOL_NAME), "rb").read())},
            "rehearsal": False,
            "lifecycle_gate": {"evidence_sha256": "c" * 64,
                               "verified_at_utc": m.now_utc()}}
    raw = m.canon_bytes(seal) + b"\n"
    with io.open(os.path.join(d, m.SEAL_REL), "wb") as fh:
        fh.write(raw)
    rc, out = cli(d, "bind-seal", "--root", d, "--txn-id", txn,
                  "--candidate-seal-sha256", sha(raw))
    assert rc == 0 and "[bind     ]" in out, out
    binds = m.load_binding_records(m.RootChain(d).open_dir(m.RES_DIR))
    assert len(binds) == 1 and binds[0]["candidate_seal_sha256"] == sha(raw)


def s33_lock_excludes_second_process():
    d = root("s33")
    seal_fixture(d)
    chain = m.RootChain(d)
    held = m.DirLock(chain, exclusive=True)
    held.acquire()
    try:
        rc, out = cli(d, "status", "--root", d)
        # status 用共享锁：独占锁被占用时应报 LOCK_BLOCKED 而不是给出判定
        assert "REFUSED_CONCURRENT" in out, out
    finally:
        held.release()


def s34_probe_platform_reports():
    # 探测成功即返回（无返回值）；不支持时抛 REFUSED_PLATFORM_UNSUPPORTED。
    assert m.probe_platform(need_write=True) is None


def s35_seq2_baseline_constants():
    assert m.SEQ2_SEAL_SHA256 == (
        "366467fec97b0ff2eccd5dda8e0cce4b9b7f3aae46c859021c656549b58650b8")
    assert m.SEQ2_MANIFEST_SHA256 == (
        "6d1a2b9cdea15bc91db199f02b76e774a0821a9e103bba281510061717942a76")
    assert m.SEQ2_ENTRY_COUNT == 26


def s36_status_reports_lock_and_exit_codes():
    d = root("s36")
    rc, out = cli(d, "status", "--root", d)
    assert rc == 0
    for tag in ("[presence ]", "[terminal ]", "[binding  ]", "[anchors  ]",
                "[lifecycle]", "MANIFEST_OWNER", "SEAL_OWNER", "ANCHOR_OWNER"):
        assert tag in out, "缺少输出段 %s" % (tag,)


CASES = [
    ("S01 无子命令被拒", s01_cli_requires_subcommand),
    ("S02 顶层 --root 写法被拒", s02_top_level_root_rejected),
    ("S03 空目录 status 为 CLEAN/NONE", s03_status_clean),
    ("S04 commit 缺 --txn-id", s04_commit_needs_txn_id),
    ("S05 bind-seal 缺候选哈希", s05_bind_needs_candidate),
    ("S06 commit 缺外部哈希", s06_commit_needs_external_hash),
    ("S07 参数哈希格式", s07_hex_param_rules),
    ("S08 重复键 JSON", s08_strict_loads_rejects_dup_keys),
    ("S09 results 不存在", s09_results_missing),
    ("S10 意图日志符号链接", s10_intent_log_symlink_rejected),
    ("S11 意图日志硬链接", s11_intent_log_hardlink_rejected),
    ("S12 终态日志倒序", s12_terminal_out_of_order_rejected),
    ("S13 绑定候选跨事务重复", s13_binding_duplicate_candidate_rejected),
    ("S14 锚定记录末尾换行", s14_anchor_trailing_newline_required),
    ("S15 锚定行非规范编码", s15_append_anchor_rejects_noncanonical),
    ("S16 锚定行哈希非十六进制", s16_append_anchor_rejects_bad_hex),
    ("S17 锚定行冻结时间倒退", s17_append_anchor_rejects_time_backwards),
    ("S18 锚定行冻结时间相等可接受", s18_append_anchor_accepts_equal_time),
    ("S19 绑定候选与意图不符", s19_append_binding_own_candidate_mismatch),
    ("S20 绑定时间早于意图", s20_append_binding_before_frozen),
    ("S21 绑定候选被其他事务认领", s21_append_binding_other_txn_candidate),
    ("S22 意图日志倒序", s22_append_intent_backwards),
    ("S23 终态 candidate/sealed 等式", s23_terminal_candidate_sealed_equality),
    ("S24 ABANDONED 不得带 SEAL 字段", s24_abandoned_terminal_must_not_carry_seal),
    ("S25 AFTER_SEAL 判定", s25_status_after_seal),
    ("S26 绑定后 SEAL 被替换", s26_seal_replaced_after_binding),
    ("S27 AFTER_ANCHOR 判定", s27_after_anchor_positive),
    ("S28 锚定行生命周期字段被改", s28_anchor_tampered_lifecycle),
    ("S29 AFTER_SEAL 禁止 abandon", s29_abandon_forbidden_after_seal),
    ("S30 绑定拒绝错误候选", s30_bind_rejects_wrong_candidate),
    ("S31 绑定拒绝重复绑定", s31_bind_rejects_duplicate),
    ("S32 绑定成功写一条", s32_bind_ok_writes_one_record),
    ("S33 共享锁遇独占锁", s33_lock_excludes_second_process),
    ("S34 probe_platform 返回证据", s34_probe_platform_reports),
    ("S35 序号 2 固定基准", s35_seq2_baseline_constants),
    ("S36 status 输出段落完整", s36_status_reports_lock_and_exit_codes),
]


def main():
    print("s5_freeze_v3_3_selftest  工具=%s" % (TOOL,))
    print("工作目录=%s" % (TMP,))
    for name, fn in CASES:
        try:
            fn()
            PASSED.append(name)
            print("PASS  %s" % (name,))
        except Exception as exc:  # noqa: BLE001 — 自检要把任何异常记为失败
            FAILED.append(name)
            print("FAIL  %s  ->  %s: %s" % (name, type(exc).__name__, exc))
    print()
    print("通过 %d / %d，失败 %d" % (len(PASSED), len(CASES), len(FAILED)))
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if not FAILED else 1


if __name__ == "__main__":
    sys.exit(main())