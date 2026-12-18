"""候选 SEAL 绑定（bind-seal）专项。"""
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
SEAL_BYTES = b'{"sequence": 3, "manifest_sha256": "deadbeef"}\n'


def sha(d):
    return hashlib.sha256(d).hexdigest()


def mk_after_seal():
    root = tempfile.mkdtemp(prefix="s5bind_")
    os.mkdir(os.path.join(root, "results"))
    rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), None, None, H)
    txn = rec["txn_id"]
    with open(os.path.join(root, "results", m.INTENT_NAME), "ab") as fh:
        fh.write(m.canon_bytes(rec) + b"\n")
    with open(os.path.join(root, m.MANIFEST_REL), "wb") as fh:
        fh.write(b"EEEE  results/e\n")
    with open(os.path.join(root, m.SEAL_REL), "wb") as fh:
        fh.write(SEAL_BYTES)
    return root, txn


def run(root, *args):
    r = subprocess.run([sys.executable, SRC] + list(args), capture_output=True,
                       text=True)
    return r.returncode, r.stdout + r.stderr


def case(name, ok, extra=""):
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        FAILED.append(name)
        print(extra)


# B1 AFTER_SEAL 且未绑定 -> 状态正确，绑定 0 条
root, txn = mk_after_seal()
rc, out = run(root, "status", "--root", root)
case("B1 AFTER_SEAL 未绑定 -> AFTER_SEAL，绑定 0 条",
     rc == 0 and "active_state=AFTER_SEAL" in out and "候选绑定 0 条" in out, out)

# B2 正确绑定
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", sha(SEAL_BYTES))
rc2, out2 = run(root, "status", "--root", root)
bfile = os.path.join(root, "results", m.BINDING_NAME)
ok = (rc == 0 and rc2 == 0 and os.path.exists(bfile)
      and "候选绑定 1 条" in out2 and "active_state=AFTER_SEAL" in out2)
case("B2 bind-seal 成功：写入 1 条绑定，状态仍为 AFTER_SEAL", ok, out + out2)

# B3 错误候选 → 拒绝，不写绑定
root, txn = mk_after_seal()
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", "0" * 64)
case("B3 候选哈希与磁盘 SEAL 不符 -> exit 4，未写绑定",
     rc == 4 and "REFUSED_EXTERNAL_HASH_MISMATCH" in out
     and not os.path.exists(os.path.join(root, "results", m.BINDING_NAME)), out)

# B4 重复绑定 → 拒绝
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", sha(SEAL_BYTES))
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", sha(SEAL_BYTES))
case("B4 同一事务重复绑定 -> exit 4 拒绝", rc == 4 and "REFUSED_INTENT_AMBIGUOUS" in out, out)

# B5 绑定存在但 SEAL 被删 → INCONSISTENT
os.unlink(os.path.join(root, m.SEAL_REL))
rc, out = run(root, "status", "--root", root)
case("B5 绑定存在但 SEAL 不在 -> INCONSISTENT，exit 1",
     rc == 1 and "已有候选绑定，但 SEAL 不在" in out, out)

# B6 COMMITTED 终态 candidate 与绑定不一致 → INCONSISTENT
root, txn = mk_after_seal()
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", sha(SEAL_BYTES))
man_sha = sha(open(os.path.join(root, m.MANIFEST_REL), "rb").read())
term = m.build_terminal(m.KIND_COMMITTED, txn, m.ST_AFTER_SEAL,
                        "1" * 64, "1" * 64, "2" * 64, man_sha, None)
with open(os.path.join(root, "results", m.TERMINAL_NAME), "ab") as fh:
    fh.write(m.canon_bytes(term) + b"\n")
rc, out = run(root, "status", "--root", root)
case("B6 COMMITTED 终态 candidate 与绑定不一致 -> INCONSISTENT",
     rc == 1 and "与绑定记录不一致" in out, out)

# B7 已绑定后 abandon → 拒绝，不建归档目录
root, txn = mk_after_seal()
rc, out = run(root, "bind-seal", "--root", root, "--txn-id", txn,
              "--candidate-seal-sha256", sha(SEAL_BYTES))
rc, out = run(root, "abandon", "--root", root, "--txn-id", txn)
arc = os.path.join(root, m.ARCHIVE_ROOT_REL, txn)
case("B7 已绑定后 abandon -> exit 4 REFUSED_ABANDON_FORBIDDEN，无归档目录",
     rc == 4 and "REFUSED_ABANDON_FORBIDDEN" in out and not os.path.exists(arc), out)

# B8 绑定记录字段集合被收紧
bad = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": "1" * 64,
       "candidate_seal_sha256": "2" * 64}
try:
    m.check_binding_record(bad, "B8")
    ok, msg = False, "未拒绝"
except m.Refused as exc:
    ok, msg = exc.reason == "REFUSED_INTENT_MALFORMED", exc.reason
case("B8 绑定记录缺 bound_at_utc -> 拒绝", ok, msg)


# B9 绑定时间早于意图 -> INCONSISTENT
root, txn = mk_after_seal()
rec = {"schema": m.BINDING_SCHEMA, "sequence": 3, "txn_id": txn,
       "candidate_seal_sha256": sha(SEAL_BYTES),
       "bound_at_utc": "2020-01-01T00:00:00+00:00"}
with open(os.path.join(root, "results", m.BINDING_NAME), "ab") as fh:
    fh.write(m.canon_bytes(rec) + b"\n")
rc, out = run(root, "status", "--root", root)
case("B9 绑定时间早于意图 -> INCONSISTENT，exit 1",
     rc == 1 and "候选绑定时间早于意图" in out, out)

print()
print("FAILED = %d" % len(FAILED))
sys.exit(1 if FAILED else 0)