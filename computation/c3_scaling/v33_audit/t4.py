"""本轮三缺口专项：绑定写端拦截、锚定行整表核对、写前时间单调。"""
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.environ.get("S5_TOOL_SRC") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "s5_freeze_v3_3.py")
spec = importlib.util.spec_from_file_location("v33", SRC)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

H = {"prereg_sha256": "a" * 64, "tool_sha256": "b" * 64,
     "seq2_seal_sha256": m.SEQ2_SEAL_SHA256,
     "lifecycle_evidence_sha256": "c" * 64}
FAILED = []
MAN_BYTES = b"EEEE  results/e\n"


def sha(d):
    return hashlib.sha256(d).hexdigest()


def base_root():
    root = tempfile.mkdtemp(prefix="s5p0_")
    os.mkdir(os.path.join(root, "results"))
    shutil.copy2(SRC, os.path.join(root, m.TOOL_NAME))
    return root


def add_intent(root, candidate=None):
    rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), candidate, None, H)
    with open(os.path.join(root, "results", m.INTENT_NAME), "ab") as fh:
        fh.write(m.canon_bytes(rec) + b"\n")
    return rec["txn_id"]


def add_binding(root, txn, candidate, when=None):
    rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": txn,
           "candidate_seal_sha256": candidate,
           "bound_at_utc": when or m.now_utc()}
    with open(os.path.join(root, "results", m.BINDING_NAME), "ab") as fh:
        fh.write(m.canon_bytes(rec) + b"\n")
    return rec


def seal_root(binding=True):
    """AFTER_SEAL 夹具：意图 + manifest + 可重建锚定行的 SEAL（+绑定）。"""
    root = base_root()
    with open(os.path.join(root, "results", m.INTENT_NAME), "ab") as fh:
        rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), None, None, H)
        fh.write(m.canon_bytes(rec) + b"\n")
    with open(os.path.join(root, m.MANIFEST_REL), "wb") as fh:
        fh.write(MAN_BYTES)
    seal = {"sequence": 3, "frozen_at_utc": m.now_utc(),
            "manifest_sha256": sha(MAN_BYTES), "prereg_sha256": "a" * 64,
            "tool": {"sha256": sha(open(os.path.join(root, m.TOOL_NAME), "rb").read())},
            "rehearsal": False,
            "lifecycle_gate": {"evidence_sha256": "c" * 64,
                               "verified_at_utc": m.now_utc()}}
    seal_bytes = m.canon_bytes(seal) + b"\n"
    with open(os.path.join(root, m.SEAL_REL), "wb") as fh:
        fh.write(seal_bytes)
    seal_sha = sha(seal_bytes)
    if binding:
        add_binding(root, rec["txn_id"], seal_sha, m.now_utc())
    return root, rec["txn_id"], seal, seal_sha


def run(root, *args):
    r = subprocess.run([sys.executable, SRC] + list(args), capture_output=True,
                       text=True)
    return r.returncode, r.stdout + r.stderr


def case(name, ok, extra=""):
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        FAILED.append(name)
        print(extra)


# --- P0-1 读取端 ---
root = base_root()
a = add_intent(root)
b = add_intent(root)
add_binding(root, a, "5" * 64, m.now_utc())
add_binding(root, b, "5" * 64, m.now_utc())
rc, out = run(root, "status", "--root", root)
case("E1 两事务绑定同一候选哈希 -> 读取端拒绝，exit 4",
     rc == 4 and "REFUSED_INTENT_AMBIGUOUS" in out, out)

root = base_root()
a = add_intent(root)
b = add_intent(root, candidate="6" * 64)
add_binding(root, a, "6" * 64, m.now_utc())
rc, out = run(root, "status", "--root", root)
case("E2 绑定候选被另一事务意图认领 -> exit 4",
     rc == 4 and "REFUSED_INTENT_AMBIGUOUS" in out, out)

# --- P0-4 ---
root, txn, seal, seal_sha = seal_root()
rc, out = run(root, "status", "--root", root)
ok1 = rc == 0 and "active_state=AFTER_SEAL" in out
with open(os.path.join(root, m.SEAL_REL), "wb") as fh:
    fh.write(b'{"sequence": 3, "tampered": true}\n')
rc, out = run(root, "status", "--root", root)
case("E3 绑定后 SEAL 被替换 -> INCONSISTENT",
     ok1 and rc == 1 and "与磁盘 SEAL 实际哈希" in out, out)

# --- P0-3 正向 ---
root, txn, seal, seal_sha = seal_root()
anchor = m.build_anchor_record(seal, seal_sha)
with open(os.path.join(root, m.ANCHOR_REL), "ab") as fh:
    fh.write(m.canon_bytes(anchor) + b"\n")
rc, out = run(root, "status", "--root", root)
case("E4 锚定行已写、终态缺失 -> AFTER_ANCHOR，exit 0",
     rc == 0 and "active_state=AFTER_ANCHOR" in out, out)

# --- P0-3 反向：manifest 被改 ---
root, txn, seal, seal_sha = seal_root()
bad = dict(anchor)
bad["manifest_sha256"] = "9" * 64
with open(os.path.join(root, m.ANCHOR_REL), "ab") as fh:
    fh.write(m.canon_bytes(bad) + b"\n")
rc, out = run(root, "status", "--root", root)
case("E5 锚定行 manifest 被改 -> INCONSISTENT",
     rc == 1 and "manifest_sha256 与磁盘 manifest 不符" in out, out)

# --- 新增：锚定行非关键字段被改（上一版子集检查会漏） ---
root, txn, seal, seal_sha = seal_root()
bad = dict(anchor)
bad["lifecycle_verified_at_utc"] = "2020-01-01T00:00:00+00:00"
with open(os.path.join(root, m.ANCHOR_REL), "ab") as fh:
    fh.write(m.canon_bytes(bad) + b"\n")
rc, out = run(root, "status", "--root", root)
case("E6 锚定行 lifecycle_verified_at_utc 被改 -> INCONSISTENT 且点名该字段",
     rc == 1 and "lifecycle_verified_at_utc 与由磁盘 SEAL 重建的预期值不符" in out,
     out)

root, txn, seal, seal_sha = seal_root()
bad = dict(anchor)
bad["superseded_sequence"] = 1
with open(os.path.join(root, m.ANCHOR_REL), "ab") as fh:
    fh.write(m.canon_bytes(bad) + b"\n")
rc, out = run(root, "status", "--root", root)
case("E7 锚定行 superseded_sequence 被改 -> INCONSISTENT",
     rc == 1 and "superseded_sequence 与由磁盘 SEAL 重建的预期值不符" in out, out)

# --- P0-5 ---
try:
    m.build_terminal(m.KIND_COMMITTED, "1" * 64, m.ST_AFTER_SEAL,
                     "2" * 64, "3" * 64, "4" * 64, "5" * 64, None)
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_STATE_MISMATCH", exc.reason
case("E8 COMMITTED 终态 candidate != sealed -> 构造期拒绝", ok, msg)

bad_term = {"schema": m.TERMINAL_SCHEMA, "sequence": 3, "txn_id": "1" * 64,
            "kind": "COMMITTED", "prev_state": m.ST_AFTER_SEAL,
            "written_at_utc": m.now_utc(), "candidate_seal_sha256": "2" * 64,
            "sealed_sha256": "3" * 64, "anchor_sha256": "4" * 64,
            "manifest_sha256": "5" * 64, "archived_manifest_rel": None}
try:
    m.check_terminal_record(bad_term, "E9")
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_INTENT_MALFORMED", exc.reason
case("E9 手工终态 candidate != sealed -> check 拒绝", ok, msg)

# --- 新增：绑定写端拦截 ---
root = base_root()
a = add_intent(root)
b = add_intent(root, candidate="7" * 64)
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": a,
           "candidate_seal_sha256": "7" * 64, "bound_at_utc": m.now_utc()}
    try:
        m.append_binding(res_fd, rec, lock)
        ok, msg = False, "写入了"
    except m.Refused as exc:
        ok, msg = exc.reason == "REFUSED_INTENT_AMBIGUOUS", exc.reason
    path = os.path.join(root, "results", m.BINDING_NAME)
    size = os.path.getsize(path) if os.path.exists(path) else 0
    case("E10 append_binding 拒绝被另一事务意图认领的候选，且零写入",
         ok and size == 0, "%s / size=%d" % (msg, size))
finally:
    os.close(res_fd)
    lock.release()

# --- 新增：绑定时间早于意图冻结时间 ---
root2 = base_root()
t2 = add_intent(root2)
chain2 = m.RootChain(root2)
lock2 = m.DirLock(chain2, exclusive=True)
fd2 = chain2.open_dir(m.RES_DIR)
lock2.acquire()
try:
    rec2 = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": t2,
            "candidate_seal_sha256": "8" * 64,
            "bound_at_utc": "2020-01-01T00:00:00+00:00"}
    try:
        m.append_binding(fd2, rec2, lock2)
        ok2, msg2 = False, "写入了"
    except m.Refused as exc:
        ok2, msg2 = exc.reason == "REFUSED_STATE_MISMATCH", exc.reason
    case("E11 append_binding 拒绝早于意图冻结时间的绑定", ok2, msg2)
finally:
    os.close(fd2)
    lock2.release()

# --- 新增：终态日志写前单调 ---
root = base_root()
txn = add_intent(root)
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    term = dict(m.build_terminal(m.KIND_ABANDONED, txn, m.ST_INTENT_ONLY,
                                 None, None, None, None, None))
    term["written_at_utc"] = m.now_utc()
    m.append_terminal(res_fd, term, lock)
    later = dict(term)
    later["txn_id"] = "f" * 64
    later["written_at_utc"] = "2020-01-01T00:00:00+00:00"
    try:
        m.append_terminal(res_fd, later, lock)
        ok3, msg3 = False, "写入了"
    except m.Refused as exc:
        ok3, msg3 = exc.reason == "REFUSED_STATE_MISMATCH", exc.reason
    lines = open(os.path.join(root, "results", m.TERMINAL_NAME), "rb").read().count(b"\n")
    case("E12 append_terminal 拒绝倒序终态，且日志仍只有 1 行",
         ok3 and lines == 1, "%s / lines=%d" % (msg3, lines))
finally:
    os.close(res_fd)
    lock.release()

# --- 新增：绑定写端同事务候选比较 ---
root = base_root()
t = add_intent(root, candidate="9" * 64)
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": t,
           "candidate_seal_sha256": "8" * 64, "bound_at_utc": m.now_utc()}
    try:
        m.append_binding(res_fd, rec, lock)
        ok4, msg4 = False, "写入了"
    except m.Refused as exc:
        ok4, msg4 = exc.reason == "REFUSED_SEAL_INTENT_DIVERGED", exc.reason
    path = os.path.join(root, "results", m.BINDING_NAME)
    size = os.path.getsize(path) if os.path.exists(path) else 0
    case("E13 append_binding 拒绝与本事务意图候选不符的绑定，且零写入",
         ok4 and size == 0, "%s / size=%d" % (msg4, size))
finally:
    os.close(res_fd)
    lock.release()

# --- 新增：锚定行 frozen_at_utc 写前单调 ---
def anchor_of(frozen):
    seal = {"sequence": 3, "frozen_at_utc": frozen,
            "manifest_sha256": "a" * 64, "prereg_sha256": "a" * 64,
            "tool": {"sha256": "b" * 64}, "rehearsal": False,
            "lifecycle_gate": {"evidence_sha256": "c" * 64,
                               "verified_at_utc": frozen}}
    return m.build_anchor_record(seal, "d" * 64)

root = base_root()
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    first = anchor_of("2026-12-08T00:00:00+00:00")
    m.append_anchor_line(res_fd, m.canon_bytes(first) + b"\n", lock)
    back = anchor_of("2026-12-07T00:00:00+00:00")
    try:
        m.append_anchor_line(res_fd, m.canon_bytes(back) + b"\n", lock)
        ok5, msg5 = False, "写入了"
    except m.Refused as exc:
        ok5, msg5 = exc.reason == "REFUSED_INCONSISTENT", exc.reason
    lines = open(os.path.join(root, m.ANCHOR_REL), "rb").read().count(b"\n")
    case("E14 append_anchor_line 拒绝冻结时间倒退，且仍只 1 行",
         ok5 and lines == 1, "%s / lines=%d" % (msg5, lines))
finally:
    os.close(res_fd)
    lock.release()

# --- 新增：历史锚定行已倒序时拒绝追加 ---
root = base_root()
with open(os.path.join(root, m.ANCHOR_REL), "wb") as fh:
    fh.write(m.canon_bytes(anchor_of("2026-12-08T00:00:00+00:00")) + b"\n")
    fh.write(m.canon_bytes(anchor_of("2026-12-07T00:00:00+00:00")) + b"\n")
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    try:
        m.append_anchor_line(res_fd,
                             m.canon_bytes(anchor_of("2026-12-09T00:00:00+00:00")) + b"\n",
                             lock)
        ok6, msg6 = False, "写入了"
    except m.Refused as exc:
        ok6, msg6 = exc.reason == "REFUSED_INTENT_MALFORMED", exc.reason
    lines = open(os.path.join(root, m.ANCHOR_REL), "rb").read().count(b"\n")
    case("E15 历史锚定行倒序 -> 拒绝追加且不修复（仍 2 行）",
         ok6 and lines == 2, "%s / lines=%d" % (msg6, lines))
finally:
    os.close(res_fd)
    lock.release()

# --- 新增：status 侧报告锚定日志时间顺序 ---
root = base_root()
anchors = [anchor_of("2026-12-08T00:00:00+00:00"),
           anchor_of("2026-12-07T00:00:00+00:00")]
fake_state = {"active_state": m.ST_AFTER_ANCHOR, "last_terminal": m.TS_NONE}
probs = m.anchor_integrity_problems(m.RootChain(root), None, anchors, [], fake_state)
case("E16 anchor_integrity 报告锚定日志时间倒序",
     any("锚定日志时间顺序被破坏" in item for item in probs), str(probs)[:400])


# --- 新增：锚定行写侧完整校验与规范编码 ---
root = base_root()
chain = m.RootChain(root)
lock = m.DirLock(chain, exclusive=True)
res_fd = chain.open_dir(m.RES_DIR)
lock.acquire()
try:
    import json as _json
    rec = anchor_of("2026-12-08T00:00:00+00:00")
    loose = _json.dumps(rec, ensure_ascii=False).encode("utf-8") + b"\n"
    try:
        m.append_anchor_line(res_fd, loose, lock)
        ok7, msg7 = False, "写入了"
    except m.Refused as exc:
        ok7, msg7 = exc.reason == "REFUSED_INCONSISTENT" and "规范编码" in exc.detail, exc.reason
    exists = os.path.exists(os.path.join(root, m.ANCHOR_REL))
    case("E17 非规范编码的锚定行 -> 拒绝且未创建文件",
         ok7 and not exists, "%s / exists=%s" % (msg7, exists))

    bad = dict(rec)
    bad["seal_sha256"] = "XYZ"
    try:
        m.append_anchor_line(res_fd, m.canon_bytes(bad) + b"\n", lock)
        ok8, msg8 = False, "写入了"
    except m.Refused as exc:
        ok8, msg8 = exc.reason == "REFUSED_INCONSISTENT" and "seal_sha256" in exc.detail, exc.reason
    exists = os.path.exists(os.path.join(root, m.ANCHOR_REL))
    case("E18 哈希字段非十六进制的锚定行 -> 拒绝且未创建文件", ok8 and not exists, msg8)
finally:
    os.close(res_fd)
    lock.release()


print()
print("FAILED = %d" % len(FAILED))
sys.exit(1 if FAILED else 0)