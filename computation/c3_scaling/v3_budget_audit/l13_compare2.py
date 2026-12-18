#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""l13_compare2.py — C-06 / L-13 的 G1–G8 逐项判定（自适应中断段，含 G6 修订口径）。

与 l13_compare.py 的差别
  1) 中断段号从 rec 检查点的 seg_rescanned 唯一非零项推断，不再写死"第 2 段"
  2) 新增 P1：中断快照 ckpt_after_run1.json 中已提交前缀命中非空（hits_prefix_records ≥ 1）
     并核对 ckpt 内 hits_prefix_sha256 与实际 hits 文件摘要一致
  3) G6 按 2026-12-15 裁定使用四式：本次运行式 + 跨运行 nominal + 跨运行 spent
     + sum(seg_spent)==hashes_actual_spent；字面式保留为历史口径记录，不计入失败项
  4) "段内 batches_done 单调"列为附加观察，不计入判定

用法：l13_compare2.py <work_root>
退出：0 全部成立；1 有任一项不成立；2 参数/文件缺失或中断段无法唯一确定。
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
notes = []


def ck(cond, gid, label, detail=""):
    rows.append((gid, bool(cond), label, detail))
    print("%s %-4s %s%s" % ("PASS" if cond else "FAIL", gid, label,
                            ("  [" + detail + "]") if detail else ""))


def note(gid, label, detail=""):
    notes.append((gid, label, detail))
    print("NOTE %-4s %s%s" % (gid, label, ("  [" + detail + "]") if detail else ""))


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
        print("usage: l13_compare2.py <work_root>", file=sys.stderr)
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

    # 中断段：seg_rescanned 唯一非零项
    rb0 = rc_.get("seg_rescanned") or []
    nz = [i for i, v in enumerate(rb0) if v]
    if len(nz) != 1:
        print("中断段无法唯一确定：seg_rescanned=%s" % rb0, file=sys.stderr)
        return 2
    k = nz[0]                      # 0-based 中断段下标
    RFROM = k + 1                  # 恢复起始段号（1-based）
    start_seg_start = SEG * k

    print("== C-06 / L-13 G1–G8（自适应）==")
    print("base.binary=%s  rec.binary=%s" % (bo.get("binary_sha256", "")[:16],
                                             ro.get("binary_sha256", "")[:16]))
    print("中断段=第 %d 段（下标 %d）  恢复起始段号=%d" % (k + 1, k, RFROM))

    ck(ro.get("segments_done") == NSEG and ro.get("range_complete") == 1, "G1",
       "segments_done=6 且 range_complete=1",
       "done=%s complete=%s" % (ro.get("segments_done"), ro.get("range_complete")))
    ck(ro.get("rescanned_batches") == SEG, "G2",
       "rescanned_batches == 1 段长", "got=%s" % ro.get("rescanned_batches"))

    def arr_eq(name):
        a = bc.get(name) or []
        b = rc_.get(name) or []
        return len(a) == NSEG and len(b) == NSEG and a == b, "base=%s rec=%s" % (a, b)

    ck(len(rb0) == NSEG and rb0[k] == SEG and all(v == 0 for i, v in enumerate(rb0) if i != k),
       "G2a", "seg_rescanned 仅第 %d 段非 0 且等于段长" % (k + 1), "rec=%s" % rb0)
    for nm in ("seg_starts", "seg_ends", "seg_spent"):
        okv, d = arr_eq(nm)
        ck(okv, "G2a", "%s 逐元素与连续运行相等" % nm, d)

    ck(len(bseg) == NSEG, "G2b", "连续运行 [seg] 行数=6", "n=%d" % len(bseg))
    ck(len(rseg) == NSEG - RFROM + 1, "G2b", "恢复运行 [seg] 行数=%d" % (NSEG - RFROM + 1),
       "n=%d" % len(rseg))
    first_ok = bool(rseg) and rseg[0][0] == RFROM and rseg[0][1] == start_seg_start
    ck(first_ok, "G2b", "恢复运行首行段序号=%d 且起点正确" % RFROM,
       "首行=%s" % ((rseg[0],) if rseg else (None,)))
    rest_ok = (len(rseg) == len(bseg) - k) and all(rseg[i] == bseg[i + k] for i in range(len(rseg)))
    ck(rest_ok, "G2b", "其余 [seg] 行与连续运行逐行一致", "rec=%s" % (rseg,))

    # G2c 外部采样
    starts, bad_starts, nrows, monotonic = set(), [], 0, True
    drops, last_done, last_start, last_segcount = [], -1, None, None
    with open(os.path.join(W, "rec_samples.csv"), "r", encoding="utf-8") as fh:
        hdr = fh.readline().strip().split(",")
        idx = {k2: i for i, k2 in enumerate(hdr)}
        for ln in fh:
            p = ln.rstrip("\n").split(",")
            if len(p) < len(hdr):
                continue
            nrows += 1
            ps = p[idx["prog_seg_start"]]
            if ps not in ("", None):
                v = int(ps)
                starts.add(v)
                if v % SEG != 0 or v < start_seg_start or v >= NSEG * SEG:
                    bad_starts.append(v)
                if v != last_start:
                    last_start, last_done = v, -1
            if p[idx["prog_batches_done"]] not in ("", None):
                d = int(p[idx["prog_batches_done"]])
                if d < last_done:
                    monotonic = False
                    drops.append((p[idx.get("ts_iso", 1)], last_done, d))
                last_done = d
            last_segcount = p[idx["seg_count"]]

    expect = [SEG * i for i in range(k, NSEG)]
    excluded = [SEG * i for i in range(0, k)]
    ck(not bad_starts and all(v not in starts for v in excluded),
       "G2c", "采样中 seg_start 不含第 1–%d 段起点" % k, "集合=%s" % sorted(starts))
    ck(sorted(starts) == expect, "G2c", "采样覆盖第 %d 段至第 6 段全部起点" % RFROM,
       "缺=%s" % [v for v in expect if v not in starts])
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
       "采样器启动 T0 早于扫描器启动 T1", "T0=%s T1=%s" % (t0, t1))
    note("G2c", "末样本 seg_count=%s，终态 ckpt seg_count=%s（v46 原文的\"覆盖全程\"由"
                "\"采样覆盖最后一段起点\"判定；末样本是否晚于最后一段提交属采样时序，"
                "不作为判据）" % (last_segcount, rc_.get("seg_count")))
    if monotonic:
        note("G2c", "段内 batches_done 单调不减（附加观察，不计入判定）")
    else:
        for ts, old, new in drops[:5]:
            note("G2c", "段内 batches_done 回退 %d -> %d 于 %s（附加观察，不计入判定）"
                 % (old, new, ts))
    note("G2c", "采样行数=%d" % nrows)

    # P1：中断快照里已提交前缀是否含真实命中
    snap = os.path.join(W, "ckpt_after_run1.json")
    if os.path.isfile(snap):
        sc = jload(snap)
        hpr = sc.get("hits_prefix_records")
        hpb = sc.get("hits_prefix_bytes")
        hps = sc.get("hits_prefix_sha256")
        ck(isinstance(hpr, int) and hpr >= 1, "P1",
           "中断时已提交前缀命中非空", "hits_prefix_records=%s" % hpr)
        ck(isinstance(hpb, int) and hpb >= 1, "P1",
           "中断时已提交前缀命中字节非零", "hits_prefix_bytes=%s" % hpb)
        hf = os.path.join(W, "hits_after_run1.jsonl")
        if os.path.isfile(hf):
            ck(hps == sha256_file(hf), "P1",
               "中断快照前缀摘要与实际文件摘要一致",
               "ckpt=%s file=%s" % (str(hps)[:16], sha256_file(hf)[:16]))
        ck(sc.get("seg_count") == k, "P1", "中断时已提交段数=%d" % k,
           "seg_count=%s" % sc.get("seg_count"))
        ck(sc.get("phase") == "scanning", "P1", "中断时 phase=scanning",
           "phase=%s" % sc.get("phase"))
    else:
        note("P1", "未找到 ckpt_after_run1.json，跳过中断态前缀判据")

    # G3–G5
    def hitset(p):
        s = []
        if not os.path.isfile(p):
            return s
        for ln in open(p, "r", encoding="utf-8"):
            ln = ln.strip()
            if not ln:
                continue
            o = json.loads(ln)
            s.append((o.get("idx"), o.get("v", o.get("variant"))))
        return s

    bh = hitset(os.path.join(W, "base/hits.jsonl"))
    rh = hitset(os.path.join(W, "rec/hits.jsonl"))
    ck(len(rh) == len(bh) >= 1 and rh == bh, "G3",
       "命中记录数与 (idx,variant) 逐行相等", "rec=%s" % (rh,))
    bsha = sha256_file(os.path.join(W, "base/hits.jsonl"))
    rsha = sha256_file(os.path.join(W, "rec/hits.jsonl"))
    ck(bsha == rsha == HITS_SHA_EXPECT, "G4", "hits.jsonl 与连续运行逐字节相同且等于 4651cf39…",
       "base=%s rec=%s" % (bsha[:8], rsha[:8]))
    ck(rc_.get("hits_prefix_bytes") == 80 and rc_.get("hits_prefix_records") == 3
       and rc_.get("hits_prefix_sha256") == HITS_SHA_EXPECT, "G5", "前缀三者一致（80 / 3 / 4651cf39…）",
       "%s/%s/%s" % (rc_.get("hits_prefix_bytes"), rc_.get("hits_prefix_records"),
                     str(rc_.get("hits_prefix_sha256"))[:8]))

    # G6 修订口径
    act, sav = ro.get("hashes_actual"), ro.get("hashes_saved")
    nom_all, nom_run = ro.get("hashes_nominal"), ro.get("hashes_nominal_this_run")
    sp, bsp = ro.get("hashes_actual_spent"), bo.get("hashes_actual_spent")
    ck(act is not None and sav is not None and nom_run is not None and act + sav == nom_run, "G6",
       "本次 actual + saved == nominal_this_run", "%s + %s vs %s" % (act, sav, nom_run))
    ck(nom_all == bo.get("hashes_nominal"), "G6", "跨运行 hashes_nominal 相等",
       "rec=%s base=%s" % (nom_all, bo.get("hashes_nominal")))
    ck(sp is not None and sp == bsp, "G6", "跨运行 hashes_actual_spent 相等",
       "rec=%s base=%s" % (sp, bsp))
    ss = sum(rc_.get("seg_spent") or [])
    ck(ss == sp, "G6", "sum(seg_spent) == hashes_actual_spent", "sum=%s spent=%s" % (ss, sp))
    ck(ro.get("hashes_actual_spent_is_lower_bound") == 1, "G6",
       "恢复侧 spent 保留下界标记", "flag=%s" % ro.get("hashes_actual_spent_is_lower_bound"))
    lit = (act is not None and sav is not None and nom_all is not None and act + sav == nom_all)
    note("G6", "字面式 actual + saved == hashes_nominal（历史口径记录，不计入判定）：%s"
         % ("成立" if lit else "不成立"))

    # G7 / G8
    ck(ro.get("indices") == bo.get("indices")
       and ro.get("first_hit_variant") == bo.get("first_hit_variant"), "G7",
       "indices / first_hit_variant 一致",
       "rec=%s/%s" % (ro.get("indices"), ro.get("first_hit_variant")))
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