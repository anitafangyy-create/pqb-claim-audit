"""v47 P2：补 three pending figures (C-15 §3).

Data sources (all local, already verified):
  F1  deliverables/evidence/run_full1_full1.err        [seg] 1/57 ... 57/57
  F2  deliverables/evidence/r29/rec_samples.csv, r30/rec_samples.csv
  F3  frozen numbers: S3 5.77, S4 6.229 (k=32/nbytes=4), S5 full1 2.168351 (k=40/nbytes=5)

Run with python3 (has matplotlib 3.10.8, numpy 2.4.4).
Labels are English on purpose: figures go into an English manuscript.
"""
from __future__ import annotations

import csv
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# --- packaging adaptation (2026-12-17): paths point into the evidence package.
# Only the directory layout changed; no drawing code and no input value changed.
FIG = Path(__file__).resolve().parent
ROOT = FIG.parent
EV = ROOT / "01_raw"

INK, TEAL, RUST, MUT, GOLD = "#191712", "#0e6153", "#a8451f", "#847b6b", "#b8860b"
plt.rcParams.update({
    "font.size": 8.5, "axes.edgecolor": "#d8d1c1", "axes.linewidth": .8,
    "figure.facecolor": "white", "savefig.dpi": 220,
    "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": MUT, "ytick.color": MUT,
})

SEG_LEN_H = 51539607552 * 12          # 618,475,290,624
BUDGET = 2 ** 45                       # 35,184,372,088,832


# ---------------------------------------------------------------- F1
def f1_budget_coverage() -> None:
    segs, cum = [], []
    pat = re.compile(r"^\[seg\] (\d+)/(\d+) \[(\d+),(\d+)\) hits\+=\d+ executed=(\d+)")
    acc = 0
    for ln in (EV / "full1" / "run_full1_full1.err").read_text().splitlines():
        m = pat.match(ln)
        if not m:
            continue
        acc += int(m.group(5))
        segs.append(int(m.group(1)))
        cum.append(acc / 1e12)

    fig, ax = plt.subplots(figsize=(6.4, 3.5))
    ax.step([0] + segs, [0] + cum, where="post", color=TEAL, lw=1.5)
    ax.axhline(BUDGET / 1e12, color=MUT, lw=.9, ls=(0, (4, 3)))
    ax.text(20.5, BUDGET / 1e12 + .55, r"frozen budget $2^{45}=35.184\times10^{12}$",
            color=MUT, fontsize=7.5)

    ax.axvspan(0, 6, color=GOLD, alpha=.13, lw=0)
    ax.axvline(6, color=RUST, lw=1.1, ls=(0, (2, 2)))
    sc = 6 * SEG_LEN_H / 1e12
    ax.plot([6], [sc], "o", ms=5, color=RUST, zorder=5)
    ax.annotate("scaled set (r29/r30): 6 segments\n"
                "%.2f$\\times10^{12}$ hashes = %.2f%% of $2^{45}$" % (sc, 100 * sc / (BUDGET / 1e12)),
                xy=(6, sc), xytext=(10.5, 1.0), color=RUST, fontsize=7.6,
                arrowprops=dict(arrowstyle="-|>", color=RUST, lw=.9,
                                shrinkA=0, shrinkB=5))
    ax.text(34, 4.6, "full run: 57 segments, 683 waves\n"
                      "%.2f$\\times10^{12}$ hashes in 4.51 h" % cum[-1],
            color=TEAL, fontsize=7.6)

    ax.set_xlim(0, 59)
    ax.set_ylim(0, BUDGET / 1e12 * 1.08)
    ax.set_xlabel("segment index")
    ax.set_ylabel(r"cumulative executed hashes ($\times 10^{12}$)")
    ax.set_title("S5 budget coverage: scaled set vs full $2^{45}$ run", fontsize=9.5, pad=8)
    ax.grid(axis="y", color="#efe9dc", lw=.7)
    ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIG / "v47_s5_budget_coverage.png")
    print("F1 ok", cum[-1], "e12 ; seg6 =", sc)


# ---------------------------------------------------------------- F2
def _load(tag: str):
    rows = list(csv.DictReader(open(EV / tag / "rec_samples.csv", encoding="utf-8")))

    def g(k):
        out = []
        for r in rows:
            try:
                out.append(float(r[k]))
            except (TypeError, ValueError):
                out.append(np.nan)
        return np.array(out)

    t = g("ts_unix") - g("ts_unix")[0]
    return t, g("hashes_spent") / 1e12, g("rescanned_batches"), g("seg_count")


def f2_recovery() -> None:
    fig, axes = plt.subplots(2, 1, figsize=(6.4, 4.9))
    meta = [
        ("r29", "r29  |  committed prefix = 1 segment, hits = 0  -> prefix empty, rejected", axes[0]),
        ("r30", "r30  |  committed prefix = 2 segments, hits = 1 (26 B)  -> accepted", axes[1]),
    ]
    for tag, title, ax in meta:
        t, spent, rescan, segn = _load(tag)
        ax.step(t, spent, where="post", color=TEAL, lw=1.3)
        prev = segn[0]
        for i in range(1, len(segn)):
            if segn[i] != prev:
                ax.axvline(t[i], color="#d8d1c1", lw=.8, zorder=0)
                prev = segn[i]
        lo, hi = spent.min(), spent.max()
        pad = (hi - lo) * .22
        ax.set_ylim(lo - pad * 1.9, hi + pad)

        ax.plot([t[0]], [spent[0]], "o", ms=5, color=INK, zorder=5)
        ax.annotate("SIGTERM preceded sampling\n(prefix already committed: %s)"
                    % ("1 segment" if tag == "r29" else "2 segments"),
                    xy=(t[0], spent[0]), xytext=(t.max() * .08, hi + pad * .45),
                    fontsize=7.2, color=INK, va="center",
                    arrowprops=dict(arrowstyle="-|>", color=INK, lw=.8, shrinkA=2, shrinkB=4))

        first = int(np.argmax(rescan > 0))
        if rescan.max() > 0:
            ax.axvline(t[first], color=RUST, lw=1.0, ls=(0, (2, 2)))
            ax.annotate("rescan of the interrupted\nsegment charged here (1 seg)",
                        xy=(t[first], spent[first]),
                        xytext=(t[first] + t.max() * .09, lo - pad * 1.30),
                        fontsize=7.2, color=RUST, va="center", ha="left",
                        arrowprops=dict(arrowstyle="-|>", color=RUST, lw=.8, shrinkA=2, shrinkB=4))

        ax.plot([t[-1]], [spent[-1]], "s", ms=4.5, color=TEAL, zorder=5)
        ax.text(t.max() * 1.0, hi + pad * .58,
                "last sample %.3f - final commit not sampled" % spent[-1],
                fontsize=7.5, color=MUT, ha="right", va="bottom")
        ax.set_title(title, fontsize=8.3, loc="left", pad=9)
        ax.set_ylabel(r"accounted hashes ($\times10^{12}$)")
        ax.grid(axis="y", color="#efe9dc", lw=.7)
        ax.set_axisbelow(True)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        ax.set_xlim(-25, t.max() * 1.02)

    axes[1].set_xlabel("elapsed time from first valid sample (s);  grey lines = segment commits")
    fig.suptitle("SIGTERM recovery: r29 and r30 sampling timelines", fontsize=9.5, y=.985)
    fig.tight_layout(rect=(0, 0, 1, .955))
    fig.savefig(FIG / "v47_recovery_timeline.png")
    print("F2 ok")


# ---------------------------------------------------------------- F3
LBL = {5.77: "5.77", 6.229: "6.229", 2.168351: "2.168"}


def f3_throughput() -> None:
    items = [
        ("S3 v1.4\nk=40,m=12,nbytes=5\nsmall range", 5.77, 0.0),
        ("S4 k=32\nnbytes=4\n1.68$\\times10^{12}$ hashes", 6.229, 0.0),
        ("S5 full1\nk=40,m=12,nbytes=5\n3.52$\\times10^{13}$ hashes", 2.168351, 0.0),
    ]
    fig, ax = plt.subplots(figsize=(6.0, 3.2))
    xs = np.arange(len(items))
    cols = [MUT, MUT, TEAL]
    ax.bar(xs, [v for _, v, _ in items], width=.52, color=cols)
    for x, (lab, v, _) in zip(xs, items):
        ax.text(x, v + .10, LBL[v], ha="center", fontsize=8.6, color=INK)
        ax.text(x, -.30, lab, ha="center", va="top", fontsize=7.2, color=MUT)
    ax.set_xticks([])
    ax.set_ylim(0, 7.0)
    ax.set_ylabel("throughput (GH/s, kernel time)")
    ax.set_title("Throughput across S3/S4/S5", fontsize=9.5, pad=8)
    ax.grid(axis="y", color="#efe9dc", lw=.7)
    ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    fig.text(.5, .015,
             "Different workloads (k, nbytes, range): the rates are shown for context and are not a "
             "performance comparison;\nthe S5 rate does not normalise the S4 rate, nor the reverse.",
             ha="center", fontsize=7.5, color=RUST)
    fig.subplots_adjust(bottom=.33, top=.88, left=.11, right=.98)
    fig.savefig(FIG / "v47_throughput_context.png")
    print("F3 ok")


if __name__ == "__main__":
    f1_budget_coverage()
    f2_recovery()
    f3_throughput()
    for p in sorted(FIG.glob("v47_*.png")):
        print(p.name, p.stat().st_size, "B")