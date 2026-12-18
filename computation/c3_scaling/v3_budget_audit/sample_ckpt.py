#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sample_ckpt.py — C-06 类 C 证据：外部进度采样器（独立于被测进程）。

在扫描器目录之外运行，按固定间隔读 ckpt.json / progress.json，写 CSV。
它不读扫描器日志，也不依赖扫描器输出，因此可以作为"不依赖自述"的观测。

用法：sample_ckpt.py <dir> <out.csv> <interval_s> <stop_flag>
退出：读到 stop_flag 后正常退出 0；参数错误 2。
"""
import json
import os
import sys
import time

COLS = ("ts_unix", "ts_iso", "ckpt_ok", "phase", "seg_count", "batches_valid",
        "hashes_spent", "rescanned_batches", "prog_ok", "prog_seg_start",
        "prog_seg_end", "prog_batches_done")


def rd(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def main(argv):
    if len(argv) < 5:
        print("usage: sample_ckpt.py <dir> <out.csv> <interval_s> <stop_flag>", file=sys.stderr)
        return 2
    d, out, interval, stop = argv[1], argv[2], float(argv[3]), argv[4]

    ck = os.path.join(d, "ckpt.json")
    pg = os.path.join(d, "progress.json")

    fh = open(out, "w", encoding="utf-8", buffering=1)
    fh.write(",".join(COLS) + "\n")

    n = 0
    while not os.path.exists(stop):
        t = time.time()
        c = rd(ck)
        p = rd(pg)
        row = [
            "%.3f" % t,
            time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)),
            "1" if c else "0",
            (c or {}).get("phase", ""),
            (c or {}).get("seg_count", ""),
            (c or {}).get("batches_valid", ""),
            (c or {}).get("hashes_spent", ""),
            (c or {}).get("rescanned_batches", ""),
            "1" if p else "0",
            (p or {}).get("seg_start", ""),
            (p or {}).get("seg_end", ""),
            (p or {}).get("batches_done", ""),
        ]
        fh.write(",".join(str(x) for x in row) + "\n")
        n += 1
        dt = interval - (time.time() - t)
        if dt > 0:
            time.sleep(dt)
    fh.close()
    print("samples=%d out=%s" % (n, out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))