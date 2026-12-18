"""§12 v4 反例夹具：全部在 /tmp 副本里跑，真实 results/ 不参与。"""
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

HASHES = {
    "prereg_sha256": "a" * 64,
    "tool_sha256": "b" * 64,
    "seq2_seal_sha256": m.SEQ2_SEAL_SHA256,
    "lifecycle_evidence_sha256": "c" * 64,
}
FAILED = []


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mk():
    root = tempfile.mkdtemp(prefix="s5v4_")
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


def add_terminal(root, txn, kind=m.KIND_ABANDONED, prev=m.ST_AFTER_MANIFEST,
                 man_sha=None, arch=None):
    rec = m.build_terminal(kind, txn, prev, None, None, None, man_sha, arch)
    append(root, m.TERMINAL_NAME, m.canon_bytes(rec) + b"\n")


def prepared(txn, prev, man_sha, arch):
    rec = {
        "schema": m.PREPARED_SCHEMA, "sequence": m.SEQUENCE_REQUIRED,
        "txn_id": txn, "prev_state": prev, "written_at_utc": m.now_utc(),
        "manifest_sha256": man_sha, "archived_manifest_rel": arch,
    }
    return m.canon_bytes(rec) + b"\n"


def status(root):
    r = subprocess.run([sys.executable, SRC, "status", "--root", root],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def case(name, ok, out):
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        FAILED.append(name)
        print(out)


# C1 空目录
root = mk()
rc, out = status(root)
case("C1 空目录 CLEAN / 全部 NONE / exit 0",
     rc == 0 and "directory=CLEAN" in out and "MANIFEST_OWNER NONE" in out
     and "SEAL_OWNER NONE" in out and "ANCHOR_OWNER NONE" in out, out)

# C2 只有意图
root = mk(); a = add_intent(root)
rc, out = status(root)
case("C2 仅意图 -> ACTIVE/INTENT_ONLY，产物 NONE",
     rc == 0 and "active_state=INTENT_ONLY" in out and "MANIFEST_OWNER NONE" in out, out)

# C3 意图 + manifest
root = mk(); a = add_intent(root); man = b"deadbeef  results/x\n"; put(root, m.MANIFEST_REL, man)
rc, out = status(root)
case("C3 意图+manifest -> AFTER_MANIFEST，MANIFEST_OWNER=txn",
     rc == 0 and "active_state=AFTER_MANIFEST" in out and ("MANIFEST_OWNER %s" % a) in out, out)

# C4 意图 + manifest + SEAL
root = mk(); a = add_intent(root); put(root, m.MANIFEST_REL, man); put(root, m.SEAL_REL, b"{}\n")
rc, out = status(root)
case("C4 加 SEAL -> AFTER_SEAL，SEAL_OWNER=txn",
     rc == 0 and "active_state=AFTER_SEAL" in out and ("SEAL_OWNER %s" % a) in out, out)

# C5 P0-5：A 已 ABANDONED，B 后来写 manifest，A 不得被污染
root = mk()
a = add_intent(root)
ma = b"AAAA  results/a\n"; put(root, m.MANIFEST_REL, ma)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_NAME, prepared(a, m.ST_AFTER_MANIFEST, sha(ma), m.ARCHIVED_MANIFEST_NAME))
put(root, arch + "/" + m.ARCHIVED_MANIFEST_NAME, ma)
os.unlink(os.path.join(root, m.MANIFEST_REL))
add_terminal(root, a, man_sha=sha(ma), arch=m.ARCHIVED_MANIFEST_NAME)
b = add_intent(root)
mb = b"BBBB  results/b\n"; put(root, m.MANIFEST_REL, mb)
rc, out = status(root)
case("C5 A 已放弃 + B 新写 manifest -> 只判 B，A 不被牵连",
     rc == 0 and "active_state=AFTER_MANIFEST" in out and ("MANIFEST_OWNER %s" % b) in out
     and a[:12] not in out, out)

# C6 PREPARE_INCOMPLETE 合法
root = mk(); a = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_TMP_NAME, prepared(a, m.ST_INTENT_ONLY, None, None))
rc, out = status(root)
case("C6 只有 .tmp 且内容自洽 -> ABANDON_PREPARE_INCOMPLETE，exit 0",
     rc == 0 and "active_state=ABANDON_PREPARE_INCOMPLETE" in out, out)

# C7 .tmp 内容损坏
root = mk(); a = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_TMP_NAME, b"{broken\n")
rc, out = status(root)
case("C7 .tmp 损坏 -> INCONSISTENT（不可解析）", rc == 1 and "不可解析" in out, out)

# C8 .tmp 属于别的事务
root = mk(); a = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_TMP_NAME, prepared("e" * 64, m.ST_INTENT_ONLY, None, None))
rc, out = status(root)
case("C8 .tmp 属于别的事务 -> INCONSISTENT（txn_id 不符）",
     rc == 1 and "txn_id 与归档目录不一致" in out, out)

# C9 .tmp + 多余条目
root = mk(); a = add_intent(root)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_TMP_NAME, prepared(a, m.ST_INTENT_ONLY, None, None))
put(root, arch + "/notes.txt", b"x")
rc, out = status(root)
case("C9 .tmp + notes.txt -> INCONSISTENT（非预期条目）", rc == 1 and "非预期条目" in out, out)

# C10 PUBLISH_LINKED：tmp 与 prepared 同 inode，nlink 2
root = mk(); a = add_intent(root); man = b"CCCC  results/c\n"; put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
p = put(root, arch + "/" + m.PREPARED_NAME, prepared(a, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
os.link(p, os.path.join(root, arch, m.PREPARED_TMP_NAME))
rc, out = status(root)
case("C10 link 已发布（同 inode/nlink 2）-> ABANDON_PUBLISH_LINKED，exit 0",
     rc == 0 and "active_state=ABANDON_PUBLISH_LINKED" in out, out)

# C11 两份独立副本（nlink 各 1）
root = mk(); a = add_intent(root); put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
body = prepared(a, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME)
put(root, arch + "/" + m.PREPARED_NAME, body)
put(root, arch + "/" + m.PREPARED_TMP_NAME, body)
rc, out = status(root)
case("C11 两份独立副本 -> INCONSISTENT（inode 不同）", rc == 1 and "不是同一个 inode" in out, out)

# C12 tmp 已删、manifest 仍在 results -> 仍是 PUBLISH_LINKED，不是 PREPARED
root = mk(); a = add_intent(root); put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_NAME,
    prepared(a, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
rc, out = status(root)
case("C12 tmp 已删+manifest 仍在 -> PUBLISH_LINKED，且不报 PREPARED",
     rc == 0 and "active_state=ABANDON_PUBLISH_LINKED" in out and "active_state=ABANDON_PREPARED" not in out, out)

# C13 ABANDON_PREPARED 合法
root = mk(); a = add_intent(root); put(root, m.MANIFEST_REL, man)
arch = "%s/%s" % (m.ARCHIVE_ROOT_REL, a)
put(root, arch + "/" + m.PREPARED_NAME,
    prepared(a, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
put(root, arch + "/" + m.ARCHIVED_MANIFEST_NAME, man)
os.unlink(os.path.join(root, m.MANIFEST_REL))
rc, out = status(root)
case("C13 证据齐全 -> ABANDON_PREPARED，exit 0", rc == 0 and "active_state=ABANDON_PREPARED" in out, out)

# C14 ABANDON_PREPARED 但 results 有 SEAL（P0-1）
put(root, m.SEAL_REL, b"{}\n")
rc, out = status(root)
case("C14 归档在途 + SEAL -> INCONSISTENT（放弃与封存互斥）",
     rc == 1 and "放弃与封存/提交互斥" in out, out)
os.unlink(os.path.join(root, m.SEAL_REL))

# C15 archived_manifest_rel 声明别的名字（P0-3）
root2 = mk(); c = add_intent(root2); put(root2, m.MANIFEST_REL, man)
arch2 = "%s/%s" % (m.ARCHIVE_ROOT_REL, c)
put(root2, arch2 + "/" + m.PREPARED_NAME, prepared(c, m.ST_AFTER_MANIFEST, sha(man), "other.sha256"))
put(root2, arch2 + "/manifest.sha256", man)
os.unlink(os.path.join(root2, m.MANIFEST_REL))
rc, out = status(root2)
case("C15 声明 other.sha256 实读 manifest.sha256 -> INCONSISTENT（archived_manifest_rel）",
     rc == 1 and "archived_manifest_rel" in out, out)

# C16 ABANDONED 终态 + SEAL：仍 INCONSISTENT，且以 ORPHAN 归属报告
root3 = mk(); d = add_intent(root3); put(root3, m.MANIFEST_REL, man)
arch3 = "%s/%s" % (m.ARCHIVE_ROOT_REL, d)
put(root3, arch3 + "/" + m.PREPARED_NAME, prepared(d, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME))
put(root3, arch3 + "/" + m.ARCHIVED_MANIFEST_NAME, man)
os.unlink(os.path.join(root3, m.MANIFEST_REL))
add_terminal(root3, d, man_sha=sha(man), arch=m.ARCHIVED_MANIFEST_NAME)
rc, out = status(root3)
case("C16a 完整 ABANDONED 终态 -> exit 0",
     rc == 0 and "active_state=NONE" in out, out)
put(root3, m.SEAL_REL, b"{}\n")
rc, out = status(root3)
case("C16b 放弃后又出现 SEAL -> INCONSISTENT（ORPHAN 归属）",
     rc == 1 and "ORPHAN" in out, out)

# C17 两个未结束事务
root4 = mk(); add_intent(root4); add_intent(root4)
rc, out = status(root4)
case("C17 两个未结束事务 -> INCONSISTENT / AMBIGUOUS",
     rc == 1 and "当前仅支持单事务" in out, out)

# C18 孤立终态（无意图）
root5 = mk()
add_terminal(root5, "f" * 64, prev=m.ST_INTENT_ONLY)
rc, out = status(root5)
case("C18 终态没有意图 -> INCONSISTENT", rc == 1 and "没有对应意图记录" in out, out)

# C19 prepared 非规范编码
root6 = mk(); e = add_intent(root6); put(root6, m.MANIFEST_REL, man)
arch6 = "%s/%s" % (m.ARCHIVE_ROOT_REL, e)
good = prepared(e, m.ST_AFTER_MANIFEST, sha(man), m.ARCHIVED_MANIFEST_NAME)
put(root6, arch6 + "/" + m.PREPARED_NAME, good.replace(b'":', b'": ', 1))
put(root6, arch6 + "/" + m.ARCHIVED_MANIFEST_NAME, man)
os.unlink(os.path.join(root6, m.MANIFEST_REL))
rc, out = status(root6)
case("C19 prepared 非规范编码 -> INCONSISTENT（不是规范编码）",
     rc == 1 and "不是规范编码" in out, out)

print()
print("FAILED = %d" % len(FAILED))
sys.exit(1 if FAILED else 0)