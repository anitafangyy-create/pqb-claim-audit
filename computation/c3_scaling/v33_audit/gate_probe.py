#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_probe.py v2 — 生命周期门槛拒绝行为的自动验收探针

相对 v1 的修正（按 2026-12-10 审核意见）：
  1. PASS 判定不再只看"非零退出 + 四项差异"，改为五项必须同时成立：
     rc 命中期望值、拒绝码命中期望值、拒绝消息命中期望字段、
     status 快照符合预期、全树差异**七个类别**全零（含 dir_mtime/links/others）。
  2. 拒绝码、字段、rc 由命令行给出，不再硬编码"只要失败就算过"。
  3. 内置自检（selfcheck）：先证明这个检测器**能发现问题**（改内容、加文件、
     加符号链接、改权限、动目录 mtime 都要被识别），自检不过则整体判 FAIL，
     避免"永远输出 PASS"的空验收器。
  4. 额外验证 status 自身是只读的（执行前后全树不变）。

用法：
  python3 gate_probe.py --expect-field persistent_storage_verified
环境变量：
  S5_TOOL_SRC / S5_CANDIDATE_EVIDENCE / TMPDIR
退出码：
  0 = 五项检查全 OK 且自检通过；1 = 任一检查失败；2 = 自检失败。
"""

import argparse
import hashlib
import json
import os
import stat
import sys
import time

import e2e_common as ec

DIFF_KEYS = ("added", "removed", "content", "mode", "dir_mtime", "links", "others")

STATUS_EXPECT = [
    ("directory=CLEAN", "目录状态应为 CLEAN"),
    ("active_state=NONE", "活动状态应为 NONE"),
    ("committed=NO", "不应有已提交事务"),
    ("last=NONE", "终态日志应为空"),
    ("[anchors  ] 共 0 行", "锚定应为 0 行"),
    ("MANIFEST_OWNER NONE", "manifest 归属应为 NONE"),
    ("SEAL_OWNER NONE", "SEAL 归属应为 NONE"),
    ("ANCHOR_OWNER NONE", "锚定归属应为 NONE"),
    ("[integrity] NO_ANCHOR_RECORD", "完整性应为 NO_ANCHOR_RECORD"),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root):
    snap = {"files": {}, "dirs": {}, "links": {}, "others": {}}
    for cur, dnames, fnames in os.walk(root, topdown=True, followlinks=False):
        rel_cur = os.path.relpath(cur, root)
        st = os.lstat(cur)
        snap["dirs"][rel_cur] = (st.st_mode & 0o7777, st.st_mtime_ns)
        for name in list(dnames):
            path = os.path.join(cur, name)
            if os.path.islink(path):
                snap["links"][os.path.relpath(path, root)] = os.readlink(path)
                dnames.remove(name)
        for name in fnames:
            path = os.path.join(cur, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                snap["links"][rel] = os.readlink(path)
            elif stat.S_ISREG(st.st_mode):
                snap["files"][rel] = (st.st_size, st.st_mode & 0o7777,
                                      sha256_file(path))
            else:
                snap["others"][rel] = stat.S_IFMT(st.st_mode)
    return snap


def diff_snap(before, after):
    out = {key: [] for key in DIFF_KEYS}
    for key in ("files", "dirs", "links", "others"):
        b, a = before[key], after[key]
        out["added"].extend("%s/%s" % (key, rel) for rel in sorted(set(a) - set(b)))
        out["removed"].extend("%s/%s" % (key, rel) for rel in sorted(set(b) - set(a)))
        for rel in sorted(set(a) & set(b)):
            if b[rel] == a[rel]:
                continue
            if key == "files":
                if b[rel][2] != a[rel][2] or b[rel][0] != a[rel][0]:
                    out["content"].append(rel)
                elif b[rel][1] != a[rel][1]:
                    out["mode"].append(rel)
            elif key == "dirs":
                out["dir_mtime"].append(rel)
            elif key == "links":
                out["links"].append(rel)
            else:
                out["others"].append(rel)
    return out


def selfcheck():
    """先证明检测器能发现问题。返回 (ok, covered, skipped)。

    两处按审核意见修正：
      1. 权限测试先显式 chmod 0600 再切到 0640 —— 否则在 umask=027 下新文件
         本来就是 0640，chmod(0640) 不产生差异，会假失败。
      2. others 类补同路径特殊文件类型变化（FIFO -> unix socket）。做不到时
         明确记为"未覆盖"，不假装七类全测。
    """
    import shutil
    import socket
    import tempfile

    base = tempfile.mkdtemp(prefix="s5sc_", dir="/tmp" if os.path.isdir("/tmp") else None)
    covered, skipped = [], []
    sock = None
    try:
        sub = os.path.join(base, "tree")
        keep = os.path.join(base, "keepdir")
        os.makedirs(sub)
        os.makedirs(keep)
        content = os.path.join(sub, "content.txt")     # 同路径改内容
        modef = os.path.join(sub, "mode.txt")          # 同路径只改权限
        gone = os.path.join(sub, "gone.txt")           # 删除
        linkf = os.path.join(sub, "link")              # 改指向
        spec = os.path.join(sub, "sp")                 # 同路径换特殊类型
        for path, text in ((content, "one\n"), (modef, "same\n"), (gone, "x\n")):
            with open(path, "w") as fh:
                fh.write(text)
        os.chmod(modef, 0o600)                         # 显式初始权限，屏蔽 umask
        os.symlink("content.txt", linkf)
        os.mkfifo(spec)
        before = snapshot(base)

        with open(content, "w") as fh:
            fh.write("two\n")                          # content
        os.chmod(modef, 0o640)                         # mode（0600 -> 0640）
        os.unlink(gone)                                # removed
        with open(os.path.join(sub, "new.txt"), "w") as fh:
            fh.write("n\n")                            # added（file）
        os.unlink(linkf)
        os.symlink("mode.txt", linkf)                  # links（同路径改指向）
        past = time.time() - 86400                     # 显式拉开差距，避开秒级粒度
        os.utime(keep, (past, past))                   # dir_mtime
        os.unlink(spec)
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(spec)                            # FIFO -> socket，同路径换类型
            covered_others = True
        except OSError as exc:
            covered_others = False
            skipped.append("others（建 socket 失败：%s）" % (exc,))

        d = diff_snap(before, snapshot(base))
        seen = {key: len(d[key]) for key in DIFF_KEYS}
        checks = [("content", seen["content"] >= 1), ("mode", seen["mode"] >= 1),
                  ("removed", seen["removed"] >= 1), ("added", seen["added"] >= 1),
                  ("links", seen["links"] >= 1), ("dir_mtime", seen["dir_mtime"] >= 1)]
        if covered_others:
            checks.append(("others", seen["others"] >= 1))
        for name, okk in checks:
            (covered if okk else skipped).append(name)
        ok = all(okk for _, okk in checks)
        print("[selfcheck] 检出计数=%s" % (seen,))
        print("[selfcheck] 覆盖=%s" % (",".join(n for n, _ in checks),))
        if skipped:
            print("[selfcheck] 未通过/未覆盖=%s" % (",".join(skipped),))
        print("[selfcheck] %s" % ("PASS" if ok else "FAIL：检测器漏检，验收结论不可信"))
        return ok, [n for n, _ in checks], skipped
    finally:
        if sock is not None:
            sock.close()
        shutil.rmtree(base, ignore_errors=True)


def list_results(root, label):
    res = os.path.join(root, "results")
    names = sorted(os.listdir(res))
    print("[%s] results/ 项数=%d" % (label, len(names)))
    for name in names:
        path = os.path.join(res, name)
        if os.path.isfile(path):
            st = os.stat(path)
            print("  %-58s %9d  %s" % (name, st.st_size, sha256_file(path)[:16]))
        else:
            print("  %-58s <dir>" % (name,))


def plant_evidence(root, src):
    dst = os.path.join(root, "results", "s5_container_lifecycle_evidence.json")
    if src:
        with open(src, "rb") as fh:
            raw = fh.read()
    else:
        tmp = ec.write_lifecycle(root, os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                                    "s5_persist_probe"),
                                 ec.now_iso())
        with open(tmp, "rb") as fh:
            raw = fh.read()
    with open(dst, "wb") as fh:
        fh.write(raw)
    ev = json.loads(raw.decode("utf-8"))
    tri = (ev.get("lifecycle_policy_verified"),
           ev.get("persistent_storage_verified"),
           ev.get("checkpoint_restore_verified"))
    return dst, hashlib.sha256(raw).hexdigest(), tri


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect-rc", type=int, default=4)
    ap.add_argument("--expect-reason", default="REFUSED_CONTAINER_LIFECYCLE_UNVERIFIED")
    ap.add_argument("--expect-field", required=True,
                    help="期望被拒的布尔字段名，例如 lifecycle_policy_verified")
    args = ap.parse_args()

    print("=" * 78)
    print("[env] python=%s" % sys.version.split()[0])
    print("[env] tool=%s" % ec.SRC)
    print("[env] tool_sha256=%s" % sha256_file(ec.SRC))
    print("[env] tmpdir=%s" % os.environ.get("TMPDIR", "<default>"))
    print("[expect] rc=%d reason=%s field=%s"
          % (args.expect_rc, args.expect_reason, args.expect_field))

    sc_ok, sc_cov, sc_skip = selfcheck()
    if not sc_ok:
        print("[verdict] SELFCHECK_FAILED")
        print("=" * 78)
        return 2

    root = ec.make_copy("gate")
    print("[copy] root=%s" % root)

    prereg = ec.write_prereg(root, ec.now_iso())
    print("[fixture] prereg=%s sha256=%s" % (prereg, sha256_file(prereg)))

    ev_path, ev_sha, tri = plant_evidence(root, os.environ.get("S5_CANDIDATE_EVIDENCE"))
    print("[fixture] lifecycle_evidence=%s" % ev_path)
    print("[fixture] evidence_sha256=%s" % ev_sha)
    print("[fixture] booleans=(lifecycle=%r, persistent=%r, checkpoint=%r)" % tri)

    list_results(root, "before")
    before = snapshot(root)
    print("[before] 全树 files=%d dirs=%d links=%d others=%d"
          % (len(before["files"]), len(before["dirs"]),
             len(before["links"]), len(before["others"])))

    cmd = ["freeze", "--prereg", "results/s5_prereg_v3.json",
           "--allow-remote-unverified"]
    print("[cmd] python3 %s %s --root %s" % (ec.SRC, " ".join(cmd), root))
    rc, out = ec.run(root, cmd)
    print("[rc=%d]" % rc)
    for line in out.strip().splitlines():
        print("  | %s" % (line,))

    after = snapshot(root)
    list_results(root, "after")
    print("[after ] 全树 files=%d dirs=%d links=%d others=%d"
          % (len(after["files"]), len(after["dirs"]),
             len(after["links"]), len(after["others"])))

    d = diff_snap(before, after)
    print("[diff] %s" % " ".join("%s=%d" % (k, len(d[k])) for k in DIFF_KEYS))
    for key in DIFF_KEYS:
        for rel in d[key]:
            print("  %-9s %s" % (key, rel))

    rc2, out2 = ec.run(root, ["status"])
    print("[status rc=%d]" % rc2)
    for line in out2.strip().splitlines():
        print("  | %s" % (line,))

    after_status = snapshot(root)
    d2 = diff_snap(after, after_status)
    status_readonly = all(not d2[k] for k in DIFF_KEYS)
    print("[status_readonly] %s" % ("OK" if status_readonly else
                                    "VIOLATION %s"
                                    % {k: d2[k] for k in DIFF_KEYS if d2[k]}))

    checks = []
    checks.append(("rc", rc == args.expect_rc))
    checks.append(("reason", ("REFUSED %s:" % args.expect_reason) in out))
    checks.append(("field", ("字段 %s " % args.expect_field) in out))
    missing = [why for token, why in STATUS_EXPECT if token not in out2]
    checks.append(("status", rc2 == 0 and not missing))
    checks.append(("diff", all(not d[k] for k in DIFF_KEYS)))
    checks.append(("status_readonly", status_readonly))

    print("[check] " + "  ".join("%s=%s" % (name, "OK" if ok else "FAIL")
                                 for name, ok in checks))
    if missing:
        print("[check] status 缺失项：%s" % "; ".join(missing))
    bad = [name for name, ok in checks if not ok]
    print("[verdict] %s" % ("PASS_REFUSED_AND_UNCHANGED" if not bad
                            else "FAIL:" + ",".join(bad)))
    print("=" * 78)
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())