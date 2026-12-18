#!/usr/bin/env python3
"""Batch-5 graphical abstract, landscape (16:9) and square (1:1).

Text-led: the abstract states what was audited, what was checked and what the
evidence supports. No throughput or GPU-centre composition.
"""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent
C_OBS = "#24558A"; C_MATH = "#13796F"; C_COND = "#C47722"; C_UNV = "#737B86"; C_TXT = "#202A35"
plt.rcParams.update({"font.family": "DejaVu Sans", "text.color": C_TXT,
                     "pdf.fonttype": 42, "svg.fonttype": "none"})


def panel(ax, x, y, w, h, head, body, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.004,rounding_size=0.008",
                                linewidth=0.9, edgecolor=color, facecolor=color, alpha=0.05))
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.004,rounding_size=0.008",
                                linewidth=0.9, edgecolor=color, facecolor="none"))
    ax.text(x + 0.012, y + h - 0.030, head, fontsize=8.2, weight="bold", color=color,
            va="top", ha="left")
    ax.text(x + 0.012, y + h - 0.062, body, fontsize=7.4, color=C_TXT, va="top", ha="left",
            linespacing=1.55)


def landscape():
    fig = plt.figure(figsize=(10.0, 5.63))
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.030, 0.930, "Auditing a post-quantum security claim",
            fontsize=13.5, weight="bold", color=C_TXT, va="top")
    ax.text(0.030, 0.868, "A Bitcoin construction, a specification-sensitive estimate, "
            "and a fixed-budget experiment — each held to the evidence it actually provides",
            fontsize=8.4, color=C_UNV, va="top")

    panel(ax, 0.030, 0.420, 0.295, 0.320, "1  CLAIM AUDITED",
          "A post-quantum construction\nwhose authors report a 128-bit\nlevel from a 64-bit query\nestimate under an unstated\nmultiplicity convention.",
          C_UNV)
    panel(ax, 0.352, 0.420, 0.295, 0.320, "2  WHAT WAS CHECKED",
          "Exact enumeration of the\nencoding predicate, recomputed\nto 10\u207b\u00b9\u00b2.\nSensitivity to five modelling\nconventions, 0.6 bit apart.\nEquivalence test, X = 29 vs 32.",
          C_MATH)
    panel(ax, 0.674, 0.420, 0.295, 0.320, "3  WHAT IS SUPPORTED",
          "Model-relative estimates, scoped\nto one configuration and one\nbudget.\nNo protocol security claim, no\nsecurity category, no ranking\nagainst other platforms.",
          C_COND)

    ax.annotate("", xy=(0.352, 0.580), xytext=(0.325, 0.580),
                arrowprops=dict(arrowstyle="-|>", lw=1.1, color=C_UNV))
    ax.annotate("", xy=(0.674, 0.580), xytext=(0.647, 0.580),
                arrowprops=dict(arrowstyle="-|>", lw=1.1, color=C_COND))

    ax.add_patch(FancyBboxPatch((0.030, 0.145), 0.939, 0.115,
                                boxstyle="round,pad=0.004,rounding_size=0.008",
                                linewidth=0.9, edgecolor=C_OBS, facecolor=C_OBS, alpha=0.05))
    ax.text(0.045, 0.230, "Verified by independent recomputation", fontsize=8.2,
            weight="bold", color=C_OBS, va="top")
    ax.text(0.045, 0.196, "p = 780555/2\u2076\u2075  (\u2212log\u2082p = 45.4259)      "
            "E[X] = 32.0000      acceptance region X \u2208 [27, 45]      "
            "98% interval for L: [39.534, 40.834]      X = 29 observed",
            fontsize=7.4, color=C_TXT, va="top")

    ax.text(0.030, 0.075,
            "Synthetic workload  \u00b7  single accelerator  \u00b7  conditional on stated assumptions  \u00b7  "
            "no live-vault inference", fontsize=7.2, color=C_UNV, va="top")
    ax.text(0.030, 0.030,
            "blue: direct observation   teal: independent mathematical recomputation   "
            "orange: conditional statement   grey: audited premise",
            fontsize=6.6, color=C_UNV, va="top")
    save(fig, "ga_batch5_16x9")


def square():
    fig = plt.figure(figsize=(8.0, 8.0))
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.040, 0.950, "Auditing a post-quantum\nsecurity claim", fontsize=15.5,
            weight="bold", color=C_TXT, va="top", linespacing=1.35)
    ax.text(0.040, 0.855, "Specification sensitivity and a fixed-budget equivalence test,\n"
            "each held to the evidence it actually provides",
            fontsize=9.0, color=C_UNV, va="top", linespacing=1.55)

    panel(ax, 0.040, 0.655, 0.920, 0.135, "1  CLAIM AUDITED",
          "A construction whose authors report a 128-bit level from a 64-bit query estimate\n"
          "under an unstated multiplicity convention.", C_UNV)
    panel(ax, 0.040, 0.445, 0.920, 0.170, "2  WHAT WAS CHECKED",
          "Exact enumeration of the encoding predicate  \u00b7  sensitivity to five modelling\n"
          "conventions (0.6 bit apart)  \u00b7  equivalence test at a frozen 2\u2074\u2075 budget,\n"
          "X = 29 against an expected 32.", C_MATH)
    panel(ax, 0.040, 0.240, 0.920, 0.165, "3  WHAT IS SUPPORTED",
          "Model-relative estimates, scoped to one configuration and one budget.\n"
          "No protocol security claim, no security category, no ranking against\n"
          "other platforms.", C_COND)

    ax.add_patch(FancyBboxPatch((0.040, 0.075), 0.920, 0.125,
                                boxstyle="round,pad=0.004,rounding_size=0.008",
                                linewidth=0.9, edgecolor=C_OBS, facecolor=C_OBS, alpha=0.05))
    ax.text(0.055, 0.180, "Verified by independent recomputation", fontsize=8.4,
            weight="bold", color=C_OBS, va="top")
    ax.text(0.055, 0.140, "p = 780555/2\u2076\u2075   \u00b7   \u2212log\u2082p = 45.4259   \u00b7   "
            "E[X] = 32.0000   \u00b7\nacceptance region X \u2208 [27, 45]   \u00b7   "
            "98% interval for L: [39.534, 40.834]",
            fontsize=7.6, color=C_TXT, va="top", linespacing=1.55)
    ax.text(0.040, 0.022,
            "Synthetic workload \u00b7 single accelerator \u00b7 conditional on stated assumptions",
            fontsize=7.2, color=C_UNV, va="bottom")
    save(fig, "ga_batch5_1x1")


def save(fig, stem):
    for ext in ("pdf", "svg", "png"):
        fig.savefig(HERE / f"{stem}.{ext}", dpi=300)
    plt.close(fig)
    print("written", stem)


if __name__ == "__main__":
    landscape(); square()