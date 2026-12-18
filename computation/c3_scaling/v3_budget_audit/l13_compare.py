#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""l13_compare.py — C-06 / L-13 的 G1–G8 逐项判定。

输入全部来自 r29_l13_rescan_probe.sh 的产物：
  base/ckpt.json, base/hits.jsonl, base.out, base.seg
  rec/ckpt.json,  rec/hits.jsonl,  rec_run2.out, rec_run2.err, rec_run2.seg
  rec_samples.csv

用法：l13_compare.py <work_root>
退出：0 全部成立；1 有任一项不成立；2 参数/文件缺失。
"""
import hashlib
import json
import os
import re
import sys

SEG = 51539607552
NSEG = 6
HITS_SHA_EXPECT = "4651cf390a87679d216c36f5b04b6e8020c9d047df4a7255f18325209ace397f"

rows = []


def ck(cond, gid, label, detail=""):
    rows.append((gid, bool(cond), label, detail))
    print("%s %-4s %s%s" % ("PASS" if cond else "FAIL", gid, label,
                            ("  [" + detail + "]") if detail else ""))


def jload(p):
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


SEG_RE = re.compile(r"\[seg\] (\d+)/(\d+) \[(\d+),(\d+)\) hits\+=(\d+) executed=(\d+)")


def parse_seg(p):
    out = []
    if not os.path.isfile(p):
        return out
    for ln in open(p, "r", encoding="utf-8"):
        m = SEG_RE.search(ln)
        if m:
            out.append((int(m.group(1)), int(m.group(3)), int(m.group(4)), int(m.group(5))))
    return out


def main(argv):
    if len(argv) < 2:
        print("usage: l13_compare.py <work_root>", file=sys.stderr)
        return 2
    W = argv[1]
    need = ["base/ckpt.json", "base/hits.jsonl", "base.out", "base.seg",
            "rec/ckpt.json", "rec/hits.jsonl", "rec_run2.out", "rec_run2.seg",
            "rec_samples.csv", "timer.txt"]
    miss = [p for p in need if not os.path.exists(os.path.join(W, p))]
    if miss:
        print("缺文件：%s" % ", ".join(miss), file=sys.stderr)
        return 2

    bc = jload(os.path.join(W, "base/ckpt.json"))
    rc_ = jload(os.path.join(W, "rec/ckpt.json"))
    bo = jload(os.path.join(W, "base.out"))
    ro = jload(os.path.join(W, "rec_run2.out"))
    bseg = parse_seg(os.path.join(W, "base.seg"))
    rseg = parse_seg(os.path.join(W, "rec_run2.seg"))

    print("== C-06 / L-13 G1–G8 ==")
    print("base.binary=%s  rec.binary=%s" % (bo.get("binary_sha256", "")[:16],
                                             ro.get("binary_sha256", "")[:16]))

    # G1
    ck(ro.get("segments_done") == NSEG and ro.get("range_complete") == 1, "G1",
       "segments_done=6 且 range_complete=1",
       "done=%s complete=%s" % (ro.get("segments_done"), ro.get("range_complete")))

    # G2
    ck(ro.get("rescanned_batches") == SEG, "G2",
       "rescanned_batches == 1 段长", "got=%s" % ro.get("rescanned_batches"))

    # G2a 四组数组逐元素
    def arr_eq(name):
        a = bc.get(name) or []
        b = rc_.get(name) or []
        return len(a) == NSEG and len(b) == NSEG and a == b, "base=%s rec=%s" % (a, b)

    rb = rc_.get("seg_rescanned") or []
    g2a1 = (len(rb) == NSEG and rb[0] == 0 and all(v == 0 for v in rb[2:])
            and rb[1] == SEG)
    ck(g2a1, "G2a", "seg_rescanned[0]==0、仅第 2 段非 0、其余为 0", "rec=%s" % rb)
    eq_st, d_st = arr_eq("seg_starts")
    ck(eq_st, "G2a", "seg_starts 逐元素与连续运行相等", d_st)
    eq_en, d_en = arr_eq("seg_ends")
    ck(eq_en, "G2a", "seg_ends 逐元素与连续运行相等", d_en)
    eq_sp, d_sp = arr_eq("seg_spent")
    ck(eq_sp, "G2a", "seg_spent 逐元素与连续运行相等", d_sp)

    # G2b [seg] 序列
    ck(len(bseg) == NSEG, "G2b", "连续运行 [seg] 行数=6", "n=%d" % len(bseg))
    ck(len(rseg) == NSEG - 1, "G2b", "恢复运行 [seg] 行数=5", "n=%d" % len(rseg))
    first_ok = bool(rseg) and rseg[0][0] == 2 and rseg[0][1] == SEG
    ck(first_ok, "G2b", "恢复运行首行段序号=2 且起点=第 2 段起点",
       "首行=%s" % ((rseg[0],) if rseg else (None,)))
    rest_ok = (len(rseg) == len(bseg) - 1) and all(rseg[i] == bseg[i + 1] for i in range(len(rseg)))
    ck(rest_ok, "G2b", "其余 [seg] 行（段号/起止/命中）与连续运行逐行一致",
       "rec=%s" % (rseg,))

    # G2c 外部采样
    starts, bad_starts, nrows, first_prog_ok, monotonic = set(), [], 0, None, True
    drops = []
    last_done = -1
    last_start = None
    last_segcount = None
    with open(os.path.join(W, "rec_samples.csv"), "r", encoding="utf-8") as fh:
        hdr = fh.readline().strip().split(",")
        idx = {k: i for i, k in enumerate(hdr)}
        for ln in fh:
            p = ln.rstrip("\n").split(",")
            if len(p) < len(hdr):
                continue
            nrows += 1
            ps = p[idx["prog_seg_start"]]
            if ps not in ("", None):
                v = int(ps)
                starts.add(v)
                if v % SEG != 0 or v < SEG or v >= NSEG * SEG:
                    bad_starts.append(v)
                # batches_done 是"段内已完成批次"，段切换时按设计归零，
                # 因此单调性只在同一 seg_start 内判定，跨段不比较。
                if v != last_start:
                    last_start = v
                    last_done = -1
            if first_prog_ok is None:
                first_prog_ok = (p[idx["prog_ok"]] == "0")
            if p[idx["prog_batches_done"]] not in ("", None):
                d = int(p[idx["prog_batches_done"]])
                if d < last_done:
                    monotonic = False
                    drops.append((p[idx.get("ts_iso", 1)], last_done, d))
                last_done = d
            last_segcount = p[idx["seg_count"]]

    ck(0 not in starts and not bad_starts, "G2c",
       "采样中 seg_start 只出现第 2–6 段起点，从未出现第 1 段起点",
       "集合=%s" % sorted(starts))
    ck(sorted(starts) == [SEG * k for k in range(1, NSEG)], "G2c",
       "采样覆盖第 2 段至第 6 段全部起点",
       "缺=%s" % [SEG * k for k in range(1, NSEG) if SEG * k not in starts])
    if monotonic:
        print("NOTE 段内 batches_done 单调不减（附加观察项，非 v46 G2c 原文判据，不计入判定）")
    else:
        print("NOTE 段内 batches_done 回退 %d 次（附加观察项，非 v46 G2c 原文判据，不计入判定）：" % len(drops))
        for ts, old, new in drops[:5]:
            print("     回退于 %s：%d -> %d" % (ts, old, new))
    t0 = t1 = None
    tp = os.path.join(W, "timer.txt")
    if os.path.isfile(tp):
        for ln in open(tp, "r", encoding="utf-8"):
            s = ln.strip()
            if s.startswith("T0="):
                t0 = float(s[3:])
            elif s.startswith("T1="):
                t1 = float(s[3:])
    ck(t0 is not None and t1 is not None and t0 < t1, "G2c",
       "采样器启动时刻 T0 早于扫描器启动时刻 T1（覆盖全程起点）",
       "T0=%s T1=%s" % (t0, t1))
    print("NOTE 首样本 prog_ok=%s（恢复运行时旧 progress.json 已存在，故此处不以 prog_ok=0 作判据）"
          % first_prog_ok)
    ck(last_segcount == str(NSEG), "G2c", "末样本晚于最后一段提交（seg_count=6）",
       "last_seg_count=%s" % last_segcount)
    print("NOTE 采样行数=%d" % nrows)

    # G3 命中集合
    def hitset(p):
        s = []
        for ln in open(p, "r", encoding="utf-8"):
            ln = ln.strip()
            if ln:
                d = json.loads(ln)
                s.append((d["idx"], d["v"]))
        return s

    bh = hitset(os.path.join(W, "base/hits.jsonl"))
    rh = hitset(os.path.join(W, "rec/hits.jsonl"))
    ck(len(rh) == 3 and rh == bh, "G3", "命中记录数 3 且 (idx,variant) 逐行相等",
       "rec=%s" % rh)

    # G4 逐字节
    bsha = sha256_file(os.path.join(W, "base/hits.jsonl"))
    rsha = sha256_file(os.path.join(W, "rec/hits.jsonl"))
    ck(bsha == rsha == HITS_SHA_EXPECT, "G4", "hits.jsonl 与连续运行逐字节相同且等于 4651cf39…",
       "base=%s rec=%s" % (bsha[:8], rsha[:8]))

    # G5 前缀三者一致
    ck(rc_.get("hits_prefix_bytes") == 80 and rc_.get("hits_prefix_records") == 3
       and rc_.get("hits_prefix_sha256") == HITS_SHA_EXPECT, "G5",
       "前缀三者一致（80 / 3 / 4651cf39…）",
       "%s/%s/%s" % (rc_.get("hits_prefix_bytes"), rc_.get("hits_prefix_records"),
                     str(rc_.get("hits_prefix_sha256"))[:8]))

    # G6 记账闭合（口径冲突，逐项如实列出）
    act = ro.get("hashes_actual")
    sav = ro.get("hashes_saved")
    nom_all = ro.get("hashes_nominal")
    nom_run = ro.get("hashes_nominal_this_run")
    lit = (act is not None and sav is not None and nom_all is not None and act + sav == nom_all)
    ck(lit, "G6", "字面式：hashes_actual + hashes_saved == hashes_nominal",
       "%s + %s vs %s" % (act, sav, nom_all))
    run_ok = (act is not None and sav is not None and nom_run is not None and act + sav == nom_run)
    ck(run_ok, "G6", "本次运行式：hashes_actual + hashes_saved == hashes_nominal_this_run",
       "%s + %s vs %s" % (act, sav, nom_run))
    same = (act == bo.get("hashes_actual") and sav == bo.get("hashes_saved"))
    ck(same, "G6", "两项分别与连续运行相等",
       "rec=(%s,%s) base=(%s,%s)" % (act, sav, bo.get("hashes_actual"), bo.get("hashes_saved")))
    # G6 的另一种读法：以"全区间名义量 + 累计实际花费"两项比较（两者都是全区间量）
    sp = ro.get("hashes_actual_spent")
    bsp = bo.get("hashes_actual_spent")
    ck(nom_all == bo.get("hashes_nominal"), "G6",
       "跨运行：hashes_nominal 与连续运行相等",
       "rec=%s base=%s" % (nom_all, bo.get("hashes_nominal")))
    ck(sp is not None and sp == bsp, "G6",
       "跨运行：hashes_actual_spent 与连续运行相等（lower_bound=%s）" % ro.get("hashes_actual_spent_is_lower_bound"),
       "rec=%s base=%s" % (sp, bsp))

    # G7
    ck(ro.get("indices") == bo.get("indices")
       and ro.get("first_hit_variant") == bo.get("first_hit_variant"), "G7",
       "indices / first_hit_variant 一致",
       "rec=%s/%s" % (ro.get("indices"), ro.get("first_hit_variant")))

    # G8
    ck(ro.get("quarantine_events") == 0, "G8", "quarantine_events == 0",
       "got=%s" % ro.get("quarantine_events"))

    bad = [r for r in rows if not r[1]]
    print()
    print("判定：%d 项成立 / %d 项不成立" % (len(rows) - len(bad), len(bad)))
    for r in bad:
        print("  - %s %s %s" % (r[0], r[2], r[3]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))