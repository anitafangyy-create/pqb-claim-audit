"""终态 schema v2 与 INTENT_ONLY 完成态专项。"""
import hashlib
import importlib.util
import os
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


def sha(d):
    return hashlib.sha256(d).hexdigest()


def mk():
    root = tempfile.mkdtemp(prefix="s5v4t_")
    os.mkdir(os.path.join(root, "results"))
    return root


def put(root, rel, data):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def append(root, name, data):
    with open(os.path.join(root, "results", name), "ab") as fh:
        fh.write(data)


def add_intent(root):
    rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), None, None, H)
    append(root, m.INTENT_NAME, m.canon_bytes(rec) + b"\n")
    return rec["txn_id"]


def prepared(txn, prev, man_sha, arch):
    rec = {"schema": m.PREPARED_SCHEMA, "sequence": m.SEQUENCE_REQUIRED,
           "txn_id": txn, "prev_state": prev, "written_at_utc": m.now_utc(),
           "manifest_sha256": man_sha, "archived_manifest_rel": arch}
    return m.canon_bytes(rec) + b"\n"


def status(root):
    r = subprocess.run([sys.executable, SRC, "status", "--root", root],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def abandon(root, txn):
    chain = m.RootChain(root)
    try:
        return m.run_abandon(chain, None, txn, False)
    finally:
        chain.close()


def case(name, ok, extra=""):
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        FAILED.append(name)
        print(extra)


# D1 INTENT_ONLY 已准备、尚未写终态 —— 曾经被误判 INCONSISTENT
root = mk(); a = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_NAME, prepared(a, m.ST_INTENT_ONLY, None, None))
rc, out = status(root)
case("D1 INTENT_ONLY 准备完成（无归档 manifest）-> ABANDON_PREPARED，exit 0",
     rc == 0 and "active_state=ABANDON_PREPARED" in out, out)

# D2 在上一步基础上续做：补终态，完整 status 必须 CLEAN
rc2 = abandon(root, a)
rc3, out3 = status(root)
term_line = open(os.path.join(root, "results", m.TERMINAL_NAME), "rb").read()
term = m.strict_loads(term_line[:-1], "terminal")
case("D2 INTENT_ONLY 续做后完整 status=CLEAN，终态 manifest 字段为 null",
     rc2 == 0 and rc3 == 0 and "active_state=NONE" in out3
     and "directory=CLEAN" in out3
     and term["manifest_sha256"] is None and term["archived_manifest_rel"] is None
     and term["schema"] == m.TERMINAL_SCHEMA,
     "%r %r\n%s\n%s" % (rc2, rc3, out3, term))

# D3 prepared 声明未归档，却出现归档 manifest
root = mk(); b = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, b)
put(root, arch + "/" + m.PREPARED_NAME, prepared(b, m.ST_INTENT_ONLY, None, None))
put(root, arch + "/" + m.ARCHIVED_MANIFEST_NAME, b"X  y\n")
rc, out = status(root)
case("D3 声明未归档但归档含 manifest -> INCONSISTENT", rc == 1 and "声明未归档" in out, out)

# D4 终态与 prepared 的 manifest 哈希不一致
root = mk(); c = add_intent(root); man = b"EEEE  results/e\n"
put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, c)
put(root, arch + "/" + m.PREPARED_NAME,
    prepared(c, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
put(root, arch + "/" + m.ARCHIVED_MANIFEST_NAME, man)
os.unlink(os.path.join(root, m.MANIFEST_REL))
term = m.build_terminal(m.KIND_ABANDONED, c, m.ST_AFTER_MANIFEST, None, None, None,
                        "0" * 64, m.ARCHIVED_MANIFEST_NAME)
append(root, m.TERMINAL_NAME, m.canon_bytes(term) + b"\n")
rc, out = status(root)
case("D4 终态 manifest_sha256 与 prepared 不一致 -> INCONSISTENT",
     rc == 1 and "终态记录的 manifest_sha256" in out, out)

# D5 v1 终态（9 字段）不静默兼容
root = mk(); d = add_intent(root)
v1 = {"schema": "pqb-s5-terminal/v1", "sequence": 3, "txn_id": d,
      "kind": "ABANDONED", "prev_state": m.ST_INTENT_ONLY,
      "written_at_utc": m.now_utc(), "candidate_seal_sha256": None,
      "sealed_sha256": None, "anchor_sha256": None}
append(root, m.TERMINAL_NAME, m.canon_bytes(v1) + b"\n")
rc, out = status(root)
case("D5 v1 终态 -> 拒绝（exit 4，字段集合不符）",
     rc == 4 and "字段集合不符" in out, out)

# D6 COMMITTED 终态缺 manifest 哈希 -> 构造期拒绝
try:
    m.build_terminal(m.KIND_COMMITTED, "1" * 64, m.ST_AFTER_SEAL,
                     "2" * 64, "3" * 64, "4" * 64, None, None)
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_PARAM_FORMAT" or exc.reason == "REFUSED_INTENT_MALFORMED", exc.reason
case("D6 COMMITTED 缺 manifest_sha256 -> 构造期拒绝", ok, msg)

# D7 AFTER_MANIFEST 终态缺归档路径 -> 构造期拒绝
try:
    m.build_terminal(m.KIND_ABANDONED, "1" * 64, m.ST_AFTER_MANIFEST,
                     None, None, None, "2" * 64, None)
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_STATE_MISMATCH", exc.reason
case("D7 AFTER_MANIFEST 终态缺 archived_manifest_rel -> 拒绝", ok, msg)


# D8 ABANDONED 终态带 candidate -> 构造期拒绝
try:
    m.build_terminal(m.KIND_ABANDONED, "1" * 64, m.ST_INTENT_ONLY,
                     "2" * 64, None, None, None, None)
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_STATE_MISMATCH", exc.reason
case("D8 ABANDONED 终态带 candidate_seal_sha256 -> 拒绝", ok, msg)

# D9 手工写入的 ABANDONED 终态带 candidate -> 读取期拒绝
root = mk(); e = add_intent(root)
bad = {"schema": m.TERMINAL_SCHEMA, "sequence": m.SEQUENCE_REQUIRED, "txn_id": e,
       "kind": "ABANDONED", "prev_state": m.ST_INTENT_ONLY,
       "written_at_utc": m.now_utc(), "candidate_seal_sha256": "7" * 64,
       "sealed_sha256": None, "anchor_sha256": None,
       "manifest_sha256": None, "archived_manifest_rel": None}
append(root, m.TERMINAL_NAME, m.canon_bytes(bad) + b"\n")
rc, out = status(root)
case("D9 手工 ABANDONED 终态带 candidate -> exit 4 拒绝",
     rc == 4 and "candidate_seal_sha256" in out, out)

# D10 COMMITTED 终态 candidate 与意图不一致 -> INCONSISTENT
root = mk()
rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), "9" * 64, None, H)
f = rec["txn_id"]
append(root, m.INTENT_NAME, m.canon_bytes(rec) + b"\n")
man = b"CCCC  results/c\n"
put(root, m.MANIFEST_REL, man)
term = m.build_terminal(m.KIND_COMMITTED, f, m.ST_AFTER_SEAL,
                        "8" * 64, "8" * 64, "6" * 64, sha(man), None)
append(root, m.TERMINAL_NAME, m.canon_bytes(term) + b"\n")
rc, out = status(root)
case("D10 终态 candidate 与意图不一致 -> INCONSISTENT",
     rc == 1 and "candidate_seal_sha256 与意图不一致" in out, out)

# D11 COMMITTED 终态 candidate 为 null -> 读取期拒绝
try:
    rec2 = {"schema": m.TERMINAL_SCHEMA, "sequence": m.SEQUENCE_REQUIRED,
            "txn_id": "1" * 64, "kind": "COMMITTED", "prev_state": m.ST_AFTER_SEAL,
            "written_at_utc": m.now_utc(), "candidate_seal_sha256": None,
            "sealed_sha256": "2" * 64, "anchor_sha256": "3" * 64,
            "manifest_sha256": "4" * 64, "archived_manifest_rel": None}
    m.check_terminal_record(rec2, "D11")
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason in ("REFUSED_PARAM_FORMAT", "REFUSED_INTENT_MALFORMED"), exc.reason
case("D11 COMMITTED 终态 candidate=null -> check 拒绝", ok, msg)

print()
print("FAILED = %d" % len(FAILED))
sys.exit(1 if FAILED else 0)