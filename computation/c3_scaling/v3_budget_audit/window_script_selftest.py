#!/usr/bin/env python3
"""窗口脚本的编排自测（桩程序，本机可跑，不需要 DCU）。

桩严格遵守真实扫描器的两条契约，避免"用假状态骗过脚本"：
  1. 退出码由**完成状态**决定：区间跑满 → 0；按 --max-segments 停在段边界且区间未满 → 6；
  2. 段内进度只写 progress.json（pid / seg_start / batches_done / waves_done），
     检查点在第一段提交前保持 phase=scanning、seg_count=0、seg_spent/seg_ends 为空。

用例：全流程成功、S1 构建失败、S2 回归失败、S4 UUID 不符、单步 S4 失败、
WORK 落 /tmp、采集器未获准、S5/S6 退出码契约（区间只有一段时必须判失败）。
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.abspath(os.path.join(HERE, "..", "..", "deliverables", "run", "dcu_window.sh"))
REAL_LAUNCHER = os.path.abspath(os.path.join(HERE, "..", "s5_launcher.py"))
SEG = 51539607552

checks = 0
failed = 0
details = []


def ck(cond, label):
    global checks, failed
    checks += 1
    if not cond:
        failed += 1
        details.append(label)
    print("  %s %s" % ("ok  " if cond else "FAIL", label))


STUB_BIN = r'''#!/usr/bin/env python3
import hashlib, json, os, sys, time
SEG = 51539607552
SELF = os.path.abspath(sys.argv[0])

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def dump(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    os.replace(tmp, path)

args = sys.argv[1:]
if args[:1] == ["--print-device"]:
    uuid = os.environ.get("STUB_PRINT_UUID", "3f2a9c110d4b4e6a9f102b7c5d8e1a44")
    print(json.dumps({"schema": "s5-device-identity/1", "index": 0, "arch": "gfx936",
                      "uuid": uuid, "uuid_note": "", "exe_sha256": sha(SELF),
                      "visible_env": {"HIP_VISIBLE_DEVICES": "-", "ROCR_VISIBLE_DEVICES": "-",
                                      "CUDA_VISIBLE_DEVICES": "-"},
                      "preflight_utc": "2026-12-14T00:00:00Z"}))
    sys.exit(0)

def val(flag, default=None):
    return args[args.index(flag) + 1] if flag in args else default

ck = val("--ckpt")
seg = int(val("--seg-len", SEG))
wave = int(val("--wave", 4294967296))
maxseg = int(val("--max-segments", 1))
nb = int(val("--n-batches", 3 * seg))
os.makedirs(ck, exist_ok=True)
state = os.path.join(ck, "ckpt.json")
prog = os.path.join(ck, "progress.json")

_req_k = int(val("--k", 40))
if os.path.exists(state):
    _c0 = json.load(open(state, encoding="utf-8"))
    if (_c0.get("params") or {}).get("k") not in (None, _req_k):
        sys.stderr.write("REFUSED_PARAM_MISMATCH k\n")
        sys.exit(4)

def archive_stale_progress():
    """镜像 R-23：只在只读校验通过后调用；归档而非删除，失败即拒。"""
    p = os.path.join(ck, "progress.json")
    t = p + ".tmp"
    if not (os.path.exists(p) or os.path.exists(t)):
        return
    q = os.path.join(ck, "quarantine")
    os.makedirs(q, exist_ok=True)
    stamp = os.environ.get("STUB_STAMP", "20261214T000000Z")
    for s, suf in ((p, ".json"), (t, ".json.tmp")):
        if os.path.exists(s):
            dst = os.path.join(q, "progress_stale_" + stamp + suf)
            if os.path.exists(dst):
                sys.stderr.write("REFUSED_STALE_PROGRESS_ARCHIVE target exists\n")
                sys.exit(3)
            os.rename(s, dst)

def hits_write(records):
    body = "".join('{"idx":%d,"v":0}\n' % i for i in range(records)).encode()
    with open(os.path.join(ck, "hits.jsonl"), "wb") as f:
        f.write(body)
    return len(body), records, hashlib.sha256(body).hexdigest()

def base(**kw):
    o = {"schema": "pqb-s5-ckpt/v3", "tool": "s5_budget_v3.5",
         "params": {"k": int(val("--k", 40)), "m": 12, "nbytes": 5,
                    "device_uuid": "3f2a9c110d4b4e6a9f102b7c5d8e1a44"},
         "phase": "idle", "seg_count": 0, "batches_valid": 0, "hashes_spent": 0,
         "hits_prefix_bytes": 0, "hits_prefix_records": 0, "hits_prefix_sha256": "0" * 64,
         "seg_starts": [], "seg_ends": [], "seg_spent": [], "seg_rescanned": [],
         "phase_seg_start": 0,
         "spent_lower_bound": 0, "rescanned_batches": 0, "quarantine_events": 0}
    o.update(kw)
    return o

def total_segments():
    return (nb + seg - 1) // seg

# 桩写出的状态必须落在真实检查点契约内（对照 s5_budget_v3.cu 的 ckpt_load 语义）：
# phase 只允许 idle|scanning；五个段数组等长且 seg_count == 长度；
# spent_lower_bound 只允许 0/1；batches_valid 等于各段长度之和；hits 前缀三元组自洽。
def validate(o, where):
    bad = []
    if o.get("schema") != "pqb-s5-ckpt/v3":
        bad.append("schema=%r" % (o.get("schema"),))
    if o.get("phase") not in ("idle", "scanning"):
        bad.append("phase=%r" % (o.get("phase"),))
    lens = {k: len(o.get(k) or []) for k in
            ("seg_starts", "seg_ends", "seg_spent", "seg_rescanned")}
    if len(set(lens.values())) != 1:
        bad.append("段数组长度不一致 %r" % (lens,))
    if o.get("seg_count") != lens["seg_starts"]:
        bad.append("seg_count=%r != len(seg_starts)=%d" % (o.get("seg_count"), lens["seg_starts"]))
    if o.get("spent_lower_bound") not in (0, 1):
        bad.append("spent_lower_bound=%r 既不是 0 也不是 1" % (o.get("spent_lower_bound"),))
    span = sum(e - s for s, e in zip(o.get("seg_starts") or [], o.get("seg_ends") or []))
    if o.get("batches_valid") != span:
        bad.append("batches_valid=%r != 段长度和 %d" % (o.get("batches_valid"), span))
    if o.get("hashes_spent", 0) < 0 or o.get("hits_prefix_bytes", 0) < 0:
        bad.append("计数为负")
    # 真实契约里 phase=scanning 只表示"正在扫下一段"，此前已提交的段仍在数组里；
    # 因此允许 seg_ends 非空，但 phase_seg_start 必须等于下一段的起点。
    if o.get("phase") == "scanning":
        want = (o.get("seg_ends") or [0])[-1] if (o.get("seg_ends") or []) else 0
        if o.get("phase_seg_start") != want:
            bad.append("phase_seg_start=%r != 下一段起点 %r" % (o.get("phase_seg_start"), want))
    if bad:
        sys.stderr.write("[stub] 非法检查点状态（%s）：%s\n" % (where, "; ".join(bad)))
        sys.exit(9)

def finalize(n):
    n = min(n, total_segments())
    kill = "ck_kill" in ck
    o = base(phase="idle", seg_count=n, batches_valid=n * seg,
             hashes_spent=n * seg * 12,
             seg_starts=[i * seg for i in range(n)],
             seg_ends=[(i + 1) * seg for i in range(n)],
             seg_spent=[seg] * n,
             seg_rescanned=([5] + [0] * (n - 1)) if kill else [0] * n,
             spent_lower_bound=1 if kill else 0,
             rescanned_batches=3 if kill else 0)
    validate(o, "finalize-pre")          # 先校验状态合法，再落盘（拒绝路径不改目录）
    b, rec, h = hits_write(n)
    o.update({"hits_prefix_bytes": b, "hits_prefix_records": rec, "hits_prefix_sha256": h})
    validate(o, "finalize")
    dump(state, o)
    if os.path.exists(prog):
        os.unlink(prog)
    sys.exit(0 if n == total_segments() else 6)

if os.path.exists(state):
    c = json.load(open(state, encoding="utf-8"))
    validate(c, "load")

archive_stale_progress()          # 只读校验之后、首次写入之前

if os.path.exists(state):
    c = json.load(open(state, encoding="utf-8"))
    if c.get("phase") == "scanning":
        finalize(maxseg)
    finalize((c.get("seg_count") or 0) + maxseg)

if "ck_kill" in ck:
    o = base(phase="scanning", seg_count=0)
    validate(o, "kill-pre")
    dump(state, o)
    if os.environ.get("STUB_RECOVERY_LOG") == "1":
        # 仅用于检验 S7 的收集范围：桩不模拟真实隔离逻辑，只放一条格式相同的隔离事件
        with open(os.path.join(ck, "recovery.log"), "a", encoding="utf-8") as f:
            f.write('{"event":"quarantine_tail","prefix_bytes":0,"tail_bytes":16,'
                    '"tail_sha256":"%s","ignored_records":0,"utc":"2026-12-14T00:00:00Z"}\n'
                    % ("ab" * 32))
    dump(prog, {"schema": "pqb-s5-progress/1", "tool": "s5_budget_v3.5", "pid": os.getpid(),
                "seg_start": 0, "seg_end": seg, "batches_done": wave, "waves_done": 1,
                "phase": "scanning", "note": "uncommitted",
                "updated_utc": "2026-12-14T00:00:00Z"})
    time.sleep(600)
    sys.exit(9)

done = 0
while done < maxseg and done < total_segments():
    o = base(phase="scanning", seg_count=done,
             seg_starts=[i * seg for i in range(done)],
             seg_ends=[(i + 1) * seg for i in range(done)],
             seg_spent=[seg] * done, seg_rescanned=[0] * done,
             phase_seg_start=done * seg,
             batches_valid=done * seg,
             hashes_spent=done * seg * 12)
    validate(o, "wave")
    dump(state, o)
    dump(prog, {"schema": "pqb-s5-progress/1", "tool": "s5_budget_v3.5", "pid": os.getpid(),
                "seg_start": done * seg, "seg_end": (done + 1) * seg,
                "batches_done": seg, "waves_done": 1,
                "phase": "scanning", "note": "uncommitted",
                "updated_utc": "2026-12-14T00:00:00Z"})
    done += 1
finalize(done)
'''

STUB_HIPCC = r'''#!/usr/bin/env bash
set -u
if [ "${1:-}" = "--version" ]; then echo "hipcc stub 0.0"; exit 0; fi
if [ "${STUB_FAIL:-}" = "s1" ]; then echo "stub build failure" >&2; exit 1; fi
out=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] || { echo "no -o" >&2; exit 2; }
cp "$STUB_SRC" "$out"; chmod +x "$out"; exit 0
'''

STUB_ROCmINFO = r'''#!/usr/bin/env bash
echo "Agent 2"
echo "  Name:                    gfx936"
echo "  Uuid:                    GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44"
'''

STUB_COLLECTOR = r'''#!/usr/bin/env python3
import json, os, sys
if "--selftest" in sys.argv:
    print("[selftest] checks=1 failed=0"); sys.exit(0)
if os.environ.get("STUB_FAIL") == "s3":
    print("stub collector failure", file=sys.stderr); sys.exit(1)
out = raw = None
a = sys.argv[1:]
i = 0
while i < len(a):
    if a[i] == "--out": out = a[i + 1]
    elif a[i] == "--raw": raw = a[i + 1]
    i += 2
if not out or not raw:
    print("--out and --raw are required", file=sys.stderr); sys.exit(2)
open(raw, "w", encoding="utf-8").write("Agent 2\n  Name: gfx936\n  Uuid: GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44\n")
json.dump({"schema": "s5-device-attrs/1.2", "mode": "on_device", "device_count": 1,
           "collector_sha256": "stub",
           "devices": [{"name": "gfx936", "offload_arch": "gfx936",
                        "uuid": "GPU-3f2a9c11-0d4b-4e6a-9f10-2b7c5d8e1a44",
                        "selected_index": 0}]},
          open(out, "w", encoding="utf-8"))
'''

STUB_TALL = r'''#!/usr/bin/env python3
import os, sys
if os.environ.get("STUB_FAIL") == "s2":
    print("[summary] tests=1 asserts=1 failed=1"); print("[verdict] FAIL"); sys.exit(1)
print("[summary] tests=31 asserts=9 failed=0"); print("[verdict] PASS"); sys.exit(0)
'''


def write(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(path, 0o755)
    return path


def build_tree(root):
    code = os.path.join(root, "code")
    aud = os.path.join(code, "v3_budget_audit")
    tools = os.path.join(root, "tools")
    dl = os.path.join(root, "deliverables")
    for d in (code, aud, tools, dl, os.path.join(root, "work")):
        os.makedirs(d, exist_ok=True)
    open(os.path.join(code, "s5_budget_v3.cu"), "w").write("// stub\n")
    shutil.copy2(REAL_LAUNCHER, os.path.join(code, "s5_launcher.py"))
    shutil.copy2(os.path.join(HERE, "postkill_assert.py"), os.path.join(aud, "postkill_assert.py"))
    write(os.path.join(code, "s5_device_attrs.py"), STUB_COLLECTOR)
    write(os.path.join(aud, "t_all.py"), STUB_TALL)
    for name in ("launcher_gate_probe.py", "device_evidence_integration.py", "device_identity_host.py"):
        write(os.path.join(aud, name), '#!/usr/bin/env python3\nprint("[stub] ok")\nraise SystemExit(0)\n')
    src = write(os.path.join(tools, "bin_template"), STUB_BIN)
    write(os.path.join(tools, "hipcc"), STUB_HIPCC)
    write(os.path.join(tools, "rocminfo"), STUB_ROCmINFO)
    return code, aud, tools, dl, src


def write_prereg(dl, collector_path):
    sha = hashlib.sha256(open(collector_path, "rb").read()).hexdigest()
    json.dump({"schema": 3, "status": "DRAFT_FOR_REVIEW", "execution_approved": False,
               "device_policy": {"approved_collector_sha256": [sha], "max_attr_age_seconds": 3600}},
              open(os.path.join(dl, "s5_prereg_v3_device_pack_draft.json"), "w", encoding="utf-8"))


def run_script(code, aud, tools, dl, work, args, env_extra, bin_path):
    env = dict(os.environ)
    env.update({
        "CODE": code, "S5_AUD": aud, "S5_HIPCC": os.path.join(tools, "hipcc"),
        "STUB_SRC": bin_path, "S5_BIN": os.path.join(code, "s5_budget_v3_dcu"),
        "S5_ROCmINFO": os.path.join(tools, "rocminfo"), "S5_PYTHON": sys.executable,
        "WORK": work, "ALLOW_TMP": "1",
    })
    env.update(env_extra)
    return subprocess.run(["bash", SCRIPT] + list(args), capture_output=True,
                          text=True, errors="replace", env=env)


def find_out(work):
    outs = [os.path.join(work, d) for d in os.listdir(work) if d.startswith("out_")]
    return max(outs) if outs else None


def read(p):
    try:
        return open(p, encoding="utf-8").read()
    except Exception:
        return ""


def main():
    keep = "--keep" in sys.argv
    root = tempfile.mkdtemp(prefix="s5win_")
    try:
        code, aud, tools, dl, src = build_tree(root)
        write_prereg(dl, os.path.join(code, "s5_device_attrs.py"))

        print("\n[case] 全流程成功")
        w1 = os.path.join(root, "work", "ok"); os.makedirs(w1, exist_ok=True)
        r = run_script(code, aud, tools, dl, w1, ["all"], {"STUB_RECOVERY_LOG": "1"}, src)
        out = find_out(w1)
        ck(r.returncode == 0, "全流程 rc=0 (got %d)" % r.returncode)
        ck(out and os.path.exists(os.path.join(out, "s7_inventory.txt")), "S7 产物存在")
        ck(out and os.path.exists(os.path.join(out, "s6_compare.txt")), "S6 对照产物存在")
        if out:
            s5 = read(os.path.join(out, "s5_pause_state.txt"))
            ck("experiment_complete=False" in s5, "S5 断言实验尚未完成")
            ck("REFUSED" not in s5, "S5 状态检查无拒绝项")
            cmp6 = read(os.path.join(out, "s6_compare.txt"))
            ck("DIFF" not in cmp6, "S6 无非预期 DIFF")
            ck("命中文件实际内容" in cmp6, "S6 读取了实际命中文件")
            ck("声明 vs 实际 ref" in cmp6 and "声明 vs 实际 resumed" in cmp6, "S6 核验命中声明与实际一致")
            ck("覆盖区间" in cmp6, "S6 断言覆盖区间终点")
            dl6 = read(os.path.join(out, "driver.log"))
            ck("pause rc=6" in dl6, "S5 实测退出码 6（区间未跑完）")
            ck("wait 返回 137" in dl6, "S6 强杀后 wait 返回 137（SIGKILL）")
            kp = os.path.join(out, "s6_progress_at_kill.json")
            ck(os.path.exists(kp), "S6 保留强杀当刻的未提交进度事件")
            if os.path.exists(kp):
                p = json.load(open(kp, encoding="utf-8"))
                ck(p.get("schema") == "pqb-s5-progress/1" and p.get("note") == "uncommitted", "进度事件标明未提交")
                ck(p.get("seg_start") == 0 and (p.get("waves_done") or 0) >= 1, "进度事件证明首段已执行部分 wave")
            ks = os.path.join(out, "s6_kill_ckpt_snapshot.json")
            ck(os.path.exists(ks), "S6 保留强杀当刻的检查点快照")
            if os.path.exists(ks):
                c = json.load(open(ks, encoding="utf-8"))
                ck(c.get("phase") == "scanning" and c.get("seg_count") == 0 and not (c.get("seg_ends") or []),
                   "强杀当刻该段尚未提交（真实检查点结构）")
            cmp4 = read(os.path.join(out, "s4_compare.txt"))
            ck("correspondence=uuid_exact" in cmp4, "S4 达成 uuid_exact")
            ck(any(n.endswith("_hits.jsonl") for n in os.listdir(out)), "S7 复制了 hits.jsonl")
            ck(any(n.endswith("_ckpt.json") for n in os.listdir(out)), "S7 复制了 ckpt.json")
            ck(any(n.endswith("_recovery.log") for n in os.listdir(out)), "S7 收集了 recovery.log")
            ch = read(os.path.join(out, "s7_content_hashes.txt"))
            ck("files=" in ch and "_recovery.log" in ch and "_hits.jsonl" in ch,
               "S7 为收集到的文件生成内容哈希清单")
            ck("postkill_state=uncommitted_at_seg_start" in read(os.path.join(out, "s6_postkill_state.txt")),
               "强杀后重新校验仍停在目段起点")

        print("\n[case] postkill_assert 单测（强杀后状态判定）")
        pa = os.path.join(aud, "postkill_assert.py")
        pd_ = os.path.join(root, "work", "postkill"); os.makedirs(pd_)
        good = {"schema": "pqb-s5-ckpt/v3", "phase": "scanning", "seg_count": 0,
                "batches_valid": 0, "seg_starts": [], "seg_ends": []}
        committed = {"schema": "pqb-s5-ckpt/v3", "phase": "idle", "seg_count": 1,
                     "batches_valid": SEG, "seg_starts": [0], "seg_ends": [SEG]}
        json.dump(good, open(os.path.join(pd_, "good.json"), "w"))
        json.dump(committed, open(os.path.join(pd_, "committed.json"), "w"))
        json.dump({"schema": "pqb-s5-progress/1", "pid": 111, "seg_start": 0, "seg_end": SEG,
                   "batches_done": 1, "waves_done": 1, "note": "uncommitted"},
                  open(os.path.join(pd_, "prog_ok.json"), "w"))
        json.dump({"schema": "pqb-s5-progress/1", "pid": 999, "seg_start": 0, "seg_end": SEG,
                   "batches_done": 1, "waves_done": 1, "note": "uncommitted"},
                  open(os.path.join(pd_, "prog_badpid.json"), "w"))
        r1 = subprocess.run([sys.executable, pa, os.path.join(pd_, "good.json"),
                             os.path.join(pd_, "prog_ok.json"), "111"], capture_output=True, text=True)
        ck(r1.returncode == 0 and "postkill_state=uncommitted_at_seg_start" in r1.stdout,
           "未提交状态 → 通过")
        r2 = subprocess.run([sys.executable, pa, os.path.join(pd_, "committed.json"), "-", "111"],
                            capture_output=True, text=True)
        ck(r2.returncode == 4 and "未命中目标中断点" in r2.stdout, "已提交状态 → 判未命中")
        r3 = subprocess.run([sys.executable, pa, os.path.join(pd_, "good.json"),
                             os.path.join(pd_, "prog_badpid.json"), "111"], capture_output=True, text=True)
        ck(r3.returncode == 4 and "pid" in r3.stdout, "进度事件 pid 不符 → 拒绝")

        print("\n[case] 拒绝路径不改目录：带旧进度的参数不符请求")
        rd = os.path.join(root, "work", "refuse"); os.makedirs(rd)
        b0 = os.path.join(code, "s5_budget_v3_dcu")
        subprocess.run([b0, "--k", "40", "--n-batches", str(2 * SEG), "--seg-len", str(SEG),
                        "--max-segments", "1", "--ckpt", rd], capture_output=True)
        # 造一个陈旧未提交进度
        stale = {"schema": "pqb-s5-progress/1", "pid": 4242, "seg_start": 0, "seg_end": SEG,
                 "batches_done": 1, "waves_done": 1, "phase": "scanning",
                 "note": "uncommitted", "updated_utc": "2026-12-14T00:00:00Z"}
        json.dump(stale, open(os.path.join(rd, "progress.json"), "w"))
        before = {n: hashlib.sha256(open(os.path.join(rd, n), "rb").read()).hexdigest()
                  for n in sorted(os.listdir(rd)) if os.path.isfile(os.path.join(rd, n))}
        r = subprocess.run([b0, "--k", "41", "--n-batches", str(2 * SEG), "--seg-len", str(SEG),
                            "--max-segments", "1", "--ckpt", rd], capture_output=True, text=True)
        after = {n: hashlib.sha256(open(os.path.join(rd, n), "rb").read()).hexdigest()
                 for n in sorted(os.listdir(rd)) if os.path.isfile(os.path.join(rd, n))}
        ck(r.returncode == 4 and "REFUSED_PARAM_MISMATCH" in r.stderr, "参数不符被拒（rc=4）")
        ck(before == after, "拒绝后目录内文件与哈希完全不变")
        ck(not os.path.exists(os.path.join(rd, "quarantine")), "拒绝路径未创建 quarantine")
        ck(json.load(open(os.path.join(rd, "progress.json")))["pid"] == 4242, "旧进度文件仍原样保留")

        print("\n[case] 合规请求：陈旧进度归档而不是无痕删除")
        ad = os.path.join(root, "work", "archive"); os.makedirs(ad)
        subprocess.run([b0, "--k", "40", "--n-batches", str(2 * SEG), "--seg-len", str(SEG),
                        "--max-segments", "1", "--ckpt", ad], capture_output=True)
        json.dump(stale, open(os.path.join(ad, "progress.json"), "w"))
        r = subprocess.run([b0, "--k", "40", "--n-batches", str(2 * SEG), "--seg-len", str(SEG),
                            "--max-segments", "1", "--ckpt", ad], capture_output=True, text=True)
        q = os.path.join(ad, "quarantine")
        ck(r.returncode == 0, "合法请求继续执行（1 段已提交 + 再跑 1 段 = 区间完成，rc=0）")
        ck(os.path.isdir(q) and any(n.startswith("progress_stale_") for n in os.listdir(q)),
           "陈旧进度被归档到 quarantine/")
        ck(not os.path.exists(os.path.join(ad, "progress.json")), "归档后原位置不再有陈旧文件")

        print("\n[case] S1 构建失败")
        w2 = os.path.join(root, "work", "f1"); os.makedirs(w2)
        r = run_script(code, aud, tools, dl, w2, ["all"], {"STUB_FAIL": "s1"}, src)
        out = find_out(w2)
        ck(r.returncode != 0, "构建失败时退出非 0")
        ck(out and not os.path.exists(os.path.join(out, "s2_t_all_pass1.log")), "S2 未启动")
        ck(out and os.path.exists(os.path.join(out, "s7_inventory.txt")), "S7 仍回收")

        print("\n[case] S2 回归失败")
        w3 = os.path.join(root, "work", "f2"); os.makedirs(w3)
        r = run_script(code, aud, tools, dl, w3, ["all"], {"STUB_FAIL": "s2"}, src)
        out = find_out(w3)
        ck(r.returncode != 0, "回归失败时退出非 0")
        ck(out and not os.path.exists(os.path.join(out, "s3_device_attrs.json")), "S3 未启动")
        ck(out and os.path.exists(os.path.join(out, "s7_inventory.txt")), "S7 仍回收")

        print("\n[case] S4 UUID 不符")
        w4 = os.path.join(root, "work", "f4"); os.makedirs(w4)
        r = run_script(code, aud, tools, dl, w4, ["all"], {"STUB_PRINT_UUID": "bb" * 16}, src)
        out = find_out(w4)
        ck(r.returncode != 0, "对应失败时退出非 0")
        ck(out and not os.path.exists(os.path.join(out, "s5_pause.out")), "S5 未启动")
        ck(out and "REFUSED: UUID 不符" in read(os.path.join(out, "s4_compare.txt")), "S4 给出 UUID 不符原因")

        print("\n[case] 单步成功（S0，无前置依赖）：回收不应把未运行的步骤判成证据缺失")
        w5b = os.path.join(root, "work", "s0ok"); os.makedirs(w5b)
        r = run_script(code, aud, tools, dl, w5b, ["S0"], {}, src)
        out = find_out(w5b)
        ck(r.returncode == 0, "单步 S0 成功退出 0 (got %d)" % r.returncode)
        ck(out and os.path.exists(os.path.join(out, "s7_inventory.txt")), "单步成功也回收证据")
        ck(out and "collect_rc=0" in read(os.path.join(out, "s7_inventory.txt")), "回收无错误")
        ck(out and "该步未运行，无 ckpt.json" in read(os.path.join(out, "driver.log")), "未运行的检查点不判缺失")

        print("\n[case] 单步 S4 缺 S3 产物：明确拒绝，不抛 traceback")
        w5c = os.path.join(root, "work", "s4nodep"); os.makedirs(w5c)
        r = run_script(code, aud, tools, dl, w5c, ["S4"], {}, src)
        out = find_out(w5c)
        cmp4 = read(os.path.join(out, "s4_compare.txt")) if out else ""
        ck(r.returncode != 0, "缺 S3 产物时 S4 失败")
        ck("缺少本次运行的 S3 采集产物" in cmp4, "给出明确原因")
        ck("Traceback" not in cmp4, "不是 Python traceback")

        print("\n[case] 单步 S4 失败")
        w5 = os.path.join(root, "work", "f5"); os.makedirs(w5)
        r = run_script(code, aud, tools, dl, w5, ["S4"], {"STUB_PRINT_UUID": "bb" * 16}, src)
        out = find_out(w5)
        ck(r.returncode != 0, "单步失败退出非 0")
        ck(out and os.path.exists(os.path.join(out, "s7_inventory.txt")), "单步模式也回收证据")

        print("\n[case] WORK 落在 /tmp")
        w6 = os.path.join("/tmp", "s5win_guard_%d" % os.getpid())
        os.makedirs(w6, exist_ok=True)
        r = run_script(code, aud, tools, dl, w6, ["all"], {"ALLOW_TMP": "0"}, src)
        ck(r.returncode != 0, "临时盘 WORK 被拒绝")
        ck("不能用于持久化验证" in (r.stdout + r.stderr), "给出拒绝原因")
        shutil.rmtree(w6, ignore_errors=True)

        print("\n[case] 采集器未获准")
        write_prereg(dl, os.path.join(code, "s5_launcher.py"))
        w7 = os.path.join(root, "work", "f7"); os.makedirs(w7)
        r = run_script(code, aud, tools, dl, w7, ["S3"], {}, src)
        out = find_out(w7)
        ck(r.returncode != 0, "未获准采集器被拒")
        ck(out and "approved" in read(os.path.join(out, "s3_policy.txt")), "S3 记录获准清单比对")

        print("\n[case] 桩契约：退出码只由完成状态决定（不写死 6）")
        b = os.path.join(root, "code", "s5_budget_v3_dcu")
        for nb_seg, maxseg, want in ((1, 1, 0), (2, 1, 6), (3, 2, 6), (3, 3, 0)):
            d = os.path.join(root, "work", "stub_%d_%d" % (nb_seg, maxseg))
            os.makedirs(d, exist_ok=True)
            p = subprocess.run([b, "--n-batches", str(nb_seg * SEG), "--seg-len", str(SEG),
                                "--wave", "4294967296", "--max-segments", str(maxseg),
                                "--ckpt", d, "--synthetic-unbound"], capture_output=True, text=True)
            ck(p.returncode == want,
               "区间 %d 段 / 跑 %d 段 → rc=%d（期望 %d）" % (nb_seg, maxseg, p.returncode, want))
            ckp = os.path.join(d, "ckpt.json")
            if p.returncode == 6:
                c = json.load(open(ckp, encoding="utf-8"))
                ck(c.get("batches_valid") == maxseg * SEG and not os.path.exists(os.path.join(d, "progress.json")),
                   "暂停态：已提交 %d 段、无残留进度事件" % maxseg)

        print("\n[case] 退出码契约：区间只有一段时 S6 对照会跑满（rc=0），必须判失败")
        w8 = os.path.join(root, "work", "f8"); os.makedirs(w8)
        r = run_script(code, aud, tools, dl, w8, ["S6"], {"NSEG_FOR_TEST": "1", "MAXSEG": "1"}, src)
        ck(r.returncode != 0, "单段区间下 S6 被判失败（完成不等于暂停）")
    finally:
        if keep:
            print("\n[keep] %s" % root)
        else:
            shutil.rmtree(root, ignore_errors=True)

    print("\n[window script selftest] checks=%d failed=%d" % (checks, failed))
    for d in details:
        print("  - %s" % d)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())