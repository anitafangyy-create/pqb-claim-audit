"""abandon 写路径冒烟：三条续做路径 + 拒绝 SEAL 后放弃。全部在 /tmp。"""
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

HASHES = {"prereg_sha256": "a" * 64, "tool_sha256": "b" * 64,
          "seq2_seal_sha256": m.SEQ2_SEAL_SHA256,
          "lifecycle_evidence_sha256": "c" * 64}
FAILED = []


def sha(d):
    return hashlib.sha256(d).hexdigest()


def mk():
    root = tempfile.mkdtemp(prefix="s5v4e_")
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
    rec = m.build_intent("freeze", m.DIR_CLEAN, m.now_utc(), None, None, HASHES)
    append(root, m.INTENT_NAME, m.canon_bytes(rec) + b"\n")
    return rec["txn_id"]


def prepared(txn, prev, man_sha, arch):
    rec = {"schema": m.PREPARED_SCHEMA, "sequence": m.SEQUENCE_REQUIRED,
           "txn_id": txn, "prev_state": prev, "written_at_utc": m.now_utc(),
           "manifest_sha256": man_sha, "archived_manifest_rel": arch}
    return m.canon_bytes(rec) + b"\n"


def abandon(root, txn):
    chain = m.RootChain(root)
    try:
        return m.run_abandon(chain, None, txn, False)
    finally:
        chain.close()


def status(root):
    r = subprocess.run([sys.executable, SRC, "status", "--root", root],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def case(name, ok, extra=""):
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        FAILED.append(name)
        print(extra)


# E1 INTENT_ONLY -> abandon
root = mk(); a = add_intent(root)
rc = abandon(root, a)
st, out = status(root)
items = sorted(os.listdir(os.path.join(root, m.ARCHIVE_ROOT_REL, a)))
case("E1 INTENT_ONLY abandon：exit 0、终态 CLEAN、归档仅 _prepared.json",
     rc == 0 and st == 0 and "active_state=NONE" in out and items == [m.PREPARED_NAME],
     "%r %r\n%s" % (rc, items, out))

# E2 AFTER_MANIFEST -> abandon（manifest 移入归档）
root = mk(); b = add_intent(root); man = b"DDDD  results/d\n"; put(root, m.MANIFEST_REL, man)
rc = abandon(root, b)
st, out = status(root)
arch = os.path.join(root, m.ARCHIVE_ROOT_REL, b)
items = sorted(os.listdir(arch))
case("E2 AFTER_MANIFEST abandon：manifest 已移入归档、results 无 manifest、CLEAN",
     rc == 0 and st == 0 and items == sorted([m.ARCHIVED_MANIFEST_NAME, m.PREPARED_NAME])
     and not os.path.exists(os.path.join(root, m.MANIFEST_REL)) and "active_state=NONE" in out,
     "%r %r\n%s" % (rc, items, out))

# E3 PREPARE_INCOMPLETE -> 续做 link 并补终态
root = mk(); c = add_intent(root); put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, c)
put(root, arch + "/" + m.PREPARED_TMP_NAME,
    prepared(c, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
rc = abandon(root, c)
st, out = status(root)
items = sorted(os.listdir(os.path.join(root, arch)))
case("E3 PREPARE_INCOMPLETE 续做：.tmp 已删、manifest 归档、CLEAN",
     rc == 0 and st == 0 and items == sorted([m.ARCHIVED_MANIFEST_NAME, m.PREPARED_NAME])
     and "active_state=NONE" in out, "%r %r\n%s" % (rc, items, out))

# E4 PUBLISH_LINKED -> 删临时名、搬 manifest、补终态
root = mk(); d = add_intent(root); put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, d)
p = put(root, arch + "/" + m.PREPARED_NAME,
        prepared(d, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
os.link(p, os.path.join(root, arch, m.PREPARED_TMP_NAME))
rc = abandon(root, d)
st, out = status(root)
items = sorted(os.listdir(os.path.join(root, arch)))
case("E4 PUBLISH_LINKED 续做：.tmp 已删、manifest 归档、CLEAN",
     rc == 0 and st == 0 and items == sorted([m.ARCHIVED_MANIFEST_NAME, m.PREPARED_NAME])
     and "active_state=NONE" in out, "%r %r\n%s" % (rc, items, out))

# E5 SEAL 存在 -> 拒绝 abandon（退出码 4）
root = mk(); e = add_intent(root); put(root, m.MANIFEST_REL, man); put(root, m.SEAL_REL, b"{}\n")
try:
    rc = abandon(root, e)
    msg = "未拒绝"
except m.Refused as exc:
    rc = exc.exit_code
    msg = exc.reason
case("E5 AFTER_SEAL -> REFUSED_ABANDON_FORBIDDEN（exit 4），未写归档与终态",
     rc == 4 and "ABANDON" in msg
     and not os.path.exists(os.path.join(root, m.ARCHIVE_ROOT_REL, e))
     and not os.path.exists(os.path.join(root, "results", m.TERMINAL_NAME)),
     "%r %s" % (rc, msg))

print()
print("FAILED = %d" % len(FAILED))
sys.exit(1 if FAILED else 0)