#!/usr/bin/env python3
"""S6 强杀后的中断点断言（可独立单测，不依赖扫描器）。

强杀发生在"观察到首段已有部分 wave 且尚未提交"之后，二者之间有间隔；
因此强杀**之后**必须重新读检查点，确认停止点仍落在目标中断点上：
  phase=scanning、seg_count=0、seg_starts/seg_ends 为空、batches_valid=0。
若此时已提交（phase=idle 或 seg_count>0），说明杀晚了一步，不能把这次运行当作
"段内强杀"的证据。progress.json 若仍存在，必须仍是未提交态且段起点为 0。

用法：postkill_assert.py <ckpt.json> <progress.json|-> <pid被强杀的进程>
退出码：0 命中目标中断点；4 未命中（已提交或结构不符）；3 文件不可读。
"""
import json
import sys


def main(argv):
    if len(argv) != 4:
        print("usage: postkill_assert.py ckpt.json progress.json|- pid", file=sys.stderr)
        return 2
    ckpt, prog, pid = argv[1], argv[2], int(argv[3])
    try:
        c = json.load(open(ckpt, encoding="utf-8"))
    except Exception as e:
        print("REFUSED: 强杀后检查点不可读：%s" % e)
        return 3
    bad = []
    if c.get("schema") != "pqb-s5-ckpt/v3":
        bad.append("schema=%r" % (c.get("schema"),))
    if c.get("phase") != "scanning":
        bad.append("phase=%r（期望 scanning）" % (c.get("phase"),))
    if c.get("seg_count") != 0:
        bad.append("seg_count=%r（期望 0）" % (c.get("seg_count"),))
    for k in ("seg_starts", "seg_ends"):
        if c.get(k):
            bad.append("%s=%r 非空（该段已提交）" % (k, c.get(k)))
    if c.get("batches_valid") not in (0, None):
        bad.append("batches_valid=%r（期望 0）" % (c.get("batches_valid"),))

    if prog != "-":
        try:
            p = json.load(open(prog, encoding="utf-8"))
        except FileNotFoundError:
            p = None
        except Exception as e:
            bad.append("progress.json 不可解析：%s" % e)
            p = None
        if p is not None:
            if p.get("schema") != "pqb-s5-progress/1":
                bad.append("progress.schema=%r" % (p.get("schema"),))
            if p.get("note") != "uncommitted":
                bad.append("progress.note=%r（期望 uncommitted）" % (p.get("note"),))
            if p.get("seg_start") != 0:
                bad.append("progress.seg_start=%r（期望 0）" % (p.get("seg_start"),))
            if p.get("pid") != pid:
                bad.append("progress.pid=%r 与被打死进程 %d 不符" % (p.get("pid"), pid))
            if (p.get("waves_done") or 0) < 1:
                bad.append("progress.waves_done=%r（期望 ≥1）" % (p.get("waves_done"),))
            print("progress: seg=[%s,%s) batches_done=%s waves_done=%s" % (
                p.get("seg_start"), p.get("seg_end"), p.get("batches_done"), p.get("waves_done")))
    print("ckpt: phase=%s seg_count=%s batches_valid=%s seg_starts=%s seg_ends=%s" % (
        c.get("phase"), c.get("seg_count"), c.get("batches_valid"),
        c.get("seg_starts"), c.get("seg_ends")))
    if bad:
        print("REFUSED: 强杀后检查点已推进，未命中目标中断点")
        for b in bad:
            print("  - %s" % b)
        return 4
    print("postkill_state=uncommitted_at_seg_start")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))