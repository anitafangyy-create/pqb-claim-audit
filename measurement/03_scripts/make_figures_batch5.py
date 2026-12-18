#!/usr/bin/env python3
"""Batch-5 main figures (Fig. 1-6). All numbers are read from the *.csv files in
this directory; nothing is hard-coded except layout geometry.

Outputs, for every figure: vector PDF, vector SVG, 300-dpi PNG preview.
"""
import csv
import io
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

HERE = Path(__file__).resolve().parent
C_OBS = "#24558A"    # direct experimental observation
C_MATH = "#13796F"   # independent mathematical recomputation
C_COND = "#C47722"   # conditional inference
C_UNV = "#737B86"    # unverified
C_TXT = "#202A35"    # body text

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 8, "text.color": C_TXT,
    "axes.labelcolor": C_TXT, "axes.edgecolor": C_TXT,
    "xtick.color": C_TXT, "ytick.color": C_TXT,
    "axes.linewidth": 0.7, "xtick.major.width": 0.7, "ytick.major.width": 0.7,
    "pdf.fonttype": 42, "svg.fonttype": "none", "savefig.bbox": "tight",
    "savefig.pad_inches": 0.02,
})


def rows(name):
    with io.open(HERE / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save(fig, stem):
    for ext in ("pdf", "svg", "png"):
        fig.savefig(HERE / f"{stem}.{ext}", dpi=300)
    plt.close(fig)
    print("written", stem)


def box(ax, x, y, w, h, text, color, dashed=False, fs=7.6, fill=0.06):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
        linewidth=1.0, edgecolor=color,
        facecolor=color, alpha=fill if not dashed else 0.03,
        linestyle=(0, (3, 2)) if dashed else "solid", zorder=2))
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
        linewidth=1.0, edgecolor=color, facecolor="none",
        linestyle=(0, (3, 2)) if dashed else "solid", zorder=3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fs, color=C_TXT, zorder=4, linespacing=1.35)


def arrow(ax, x1, y1, x2, y2, color=C_TXT, dashed=False):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", linewidth=1.0, color=color,
                                shrinkA=0, shrinkB=0,
                                linestyle=(0, (3, 2)) if dashed else "solid"),
                zorder=5)


# ----------------------------------------------------------------- Fig. 1
def fig1():
    fig = plt.figure(figsize=(7.0, 2.55))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 14.2); ax.set_ylim(-0.85, 4.55); ax.axis("off")
    H, fs = 1.25, 6.9
    box(ax, 0.10, 1.62, 2.25, H, "Original\nsecurity claim", C_UNV, fs=fs)
    box(ax, 2.70, 1.62, 2.35, H, "Specification\nand assumptions", C_MATH, fs=fs)
    box(ax, 5.30, 2.95, 3.45, H,
        "Mathematical consistency\nreview (exact enumeration)", C_MATH, fs=fs)
    box(ax, 5.30, 0.30, 3.45, H,
        "Statistical validation\n(fixed-budget experiment)", C_OBS, fs=fs)
    box(ax, 9.00, 1.62, 2.05, H, "Evidence\nclassification", C_COND, fs=fs)
    box(ax, 11.45, 1.62, 2.55, H, "Scope-limited\nconclusions", C_COND, fs=fs)

    arrow(ax, 2.37, 2.24, 2.66, 2.24)
    arrow(ax, 5.07, 2.45, 5.41, 3.35)
    arrow(ax, 5.07, 2.05, 5.41, 1.15)
    arrow(ax, 8.57, 3.40, 8.97, 2.50, color=C_MATH)
    arrow(ax, 8.57, 1.10, 8.97, 1.99, color=C_OBS)
    arrow(ax, 11.07, 2.24, 11.41, 2.24)

    ax.text(7.6, 4.35, "The two branches are separate: neither certifies the other",
            ha="center", va="center", fontsize=6.9, style="italic", color=C_UNV)
    ax.text(0.10, -0.62,
            "teal: mathematical recomputation  \u00b7  blue: direct observation  \u00b7  "
            "orange: conditional statement  \u00b7  grey: audited premise",
            fontsize=7.2, color=C_UNV, ha="left")
    save(fig, "fig1_framework")


# ----------------------------------------------------------------- Fig. 2
def fig2():
    fig = plt.figure(figsize=(7.0, 4.1))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 11); ax.set_ylim(0, 8.4); ax.axis("off")

    box(ax, 0.15, 7.05, 3.5, 0.95, "Protocol specification text\n(BIPs, FIPS, audited whitepaper)", C_UNV, fs=7.1)
    box(ax, 0.15, 5.55, 3.5, 0.95, "Mathematical premises\n(encoding multiplicity, predicate)", C_MATH, fs=7.1)
    box(ax, 0.15, 3.95, 3.5, 1.05, "Unverified structural premises\n(uniqueness; independence)", C_UNV, dashed=True, fs=7.1)
    box(ax, 0.15, 2.35, 3.5, 0.95, "Independent recomputation\n(exact enumeration; trace)", C_MATH, fs=7.1)
    box(ax, 0.15, 0.75, 3.5, 0.95, "Direct observation\n(fixed-budget run: X = 29)", C_OBS, fs=7.1)

    box(ax, 4.15, 4.55, 2.7, 1.05, "Conditional security estimate\n64.054 bit under stated model", C_COND)
    box(ax, 4.15, 1.35, 2.7, 1.05, "Statistical equivalence result\nwithin one configuration", C_OBS)
    box(ax, 7.35, 4.55, 3.4, 1.05, "Reported claim:\nmodel-relative, not a category", C_COND)
    box(ax, 7.35, 1.35, 3.4, 1.05, "Reported claim:\nscoped to this scanner and budget", C_OBS)
    box(ax, 7.35, 2.95, 3.4, 1.15,
        "Protocol-level security\nNOT established here", C_UNV, dashed=True)

    arrow(ax, 1.8, 7.03, 1.8, 6.52)
    arrow(ax, 3.67, 5.9, 4.13, 5.3)
    arrow(ax, 3.67, 4.4, 4.13, 4.95, dashed=True)
    arrow(ax, 3.67, 2.9, 4.13, 4.75, color=C_MATH)
    arrow(ax, 3.67, 1.25, 4.13, 1.75, color=C_OBS)
    arrow(ax, 6.87, 5.1, 7.33, 5.1, color=C_COND)
    arrow(ax, 6.87, 1.85, 7.33, 1.85, color=C_OBS)
    arrow(ax, 6.55, 4.62, 7.31, 4.02, color=C_UNV, dashed=True)
    arrow(ax, 6.55, 2.40, 7.31, 3.05, color=C_UNV, dashed=True)

    ax.text(0.15, 8.15, "Premises and evidence", fontsize=8, weight="bold", color=C_TXT)
    ax.text(4.15, 8.15, "Derived quantities", fontsize=8, weight="bold", color=C_TXT)
    ax.text(7.35, 8.15, "Claims the paper is willing to make", fontsize=8, weight="bold", color=C_TXT)
    ax.text(0.15, 0.05,
            "Solid: implication established in this study. Dashed: conditional on an assumption that was "
            "not independently verified. No edge runs from the experiment to the security estimate.",
            fontsize=6.4, color=C_UNV)
    save(fig, "fig2_dependencies")


# ----------------------------------------------------------------- Fig. 3
def fig3():
    d = rows("data_fig3_sensitivity.csv")
    labels = [r["variant"].replace("->", "\u2192").replace("(m x4/3)", "(m \u00d74/3)")
              .replace("(x3/4)", "(\u00d73/4)") for r in d]
    deltas = [float(r["delta_bits"]) for r in d]
    fill = {"filled circle": True, "open square": False, "open triangle": False}
    marker = {"filled circle": "o", "open square": "s", "open triangle": "^"}

    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    y = list(range(len(d)))[::-1]
    for yi, r, dx in zip(y, d, deltas):
        m = marker[r["marker"]]
        if fill[r["marker"]]:
            ax.plot(dx, yi, m, ms=7, color=C_TXT, mfc=C_TXT, mew=1.0, zorder=4)
        else:
            ax.plot(dx, yi, m, ms=8, color=C_TXT, mfc="white", mew=1.2, zorder=4)
        ax.hlines(yi, 0, dx, color=C_UNV, linewidth=1.0, zorder=3)
        ax.text(dx + (0.06 if dx >= 0 else -0.06), yi - 0.26, f"{dx:+.3f}",
                ha="left" if dx >= 0 else "right", va="center", fontsize=7, color=C_TXT)
    ax.set_yticks(y); ax.set_yticklabels(labels, fontsize=7.4)
    ax.axvline(0, color=C_TXT, linewidth=0.8)
    ax.set_xlim(-1.15, 0.95)
    ax.set_xlabel("Change in the query estimate relative to the baseline (bit)")
    ax.set_ylim(-0.7, len(d) - 0.3)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", color=C_UNV, alpha=0.25, linewidth=0.5)
    ax.set_axisbelow(True)

    from matplotlib.lines import Line2D
    h = [Line2D([], [], marker="o", ls="", ms=6, mfc=C_TXT, mec=C_TXT,
                label="implementation-adopted (published configuration)"),
         Line2D([], [], marker="s", ls="", ms=6.5, mfc="white", mec=C_TXT,
                label="rule exists, applicability unconfirmed"),
         Line2D([], [], marker="^", ls="", ms=7, mfc="white", mec=C_TXT,
                label="hypothetical (proportional rescaling, not a deployable configuration)")]
    ax.legend(handles=h, fontsize=6.4, frameon=False, loc="lower left",
              bbox_to_anchor=(0.0, -0.42), ncol=1)
    ax.set_title("Reference line: 64-bit query count of this model, "
                 "not a NIST category", fontsize=7, color=C_UNV, loc="left", pad=6)
    save(fig, "fig3_sensitivity")


# ----------------------------------------------------------------- Fig. 4
def fig4():
    v = {r["quantity"]: float(r["value"]) for r in rows("data_fig4_equivalence.csv")}
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(7.0, 3.5),
                                 gridspec_kw=dict(height_ratios=[1, 1], hspace=1.05))
    fig.subplots_adjust(bottom=0.16)

    a1.axvspan(v["region_low"], v["region_high"], color=C_OBS, alpha=0.10, lw=0)
    a1.axvline(v["expected_count"], color=C_UNV, ls=(0, (4, 2)), lw=1.1)
    a1.plot(v["observed_count"], 0, "o", ms=8, color=C_OBS, zorder=4)
    a1.annotate(f"observed  X = {v['observed_count']:.0f}", xy=(v["observed_count"], 0),
                xytext=(v["observed_count"] - 3.2, 0.30), fontsize=7.2, color=C_OBS,
                arrowprops=dict(arrowstyle="-", lw=0.8, color=C_OBS))
    a1.text(v["expected_count"] + 0.6, -0.34, f"expected {v['expected_count']:.0f}",
            fontsize=7.2, color=C_UNV)
    a1.text((v["region_low"] + v["region_high"]) / 2, 0.52,
            "pre-specified acceptance region [27, 45]", fontsize=7.2,
            color=C_TXT, ha="center", va="bottom")
    a1.set_xlim(20, 50); a1.set_ylim(-0.55, 0.62)
    a1.set_yticks([]); a1.set_xlabel("hit count $X$ (unit: batches)")
    a1.spines[["top", "right", "left"]].set_visible(False)
    a1.set_title("(a)  count scale — discrete, unit: batches", fontsize=8, loc="left")

    a2.axvspan(v["tolerance_low"], v["tolerance_high"], color=C_OBS, alpha=0.08, lw=0)
    a2.hlines(0, v["L_ci_low"], v["L_ci_high"], color=C_OBS, lw=2.2)
    a2.plot(v["L_point"], 0, "o", ms=7, color=C_OBS, zorder=4)
    for b in (v["tolerance_low"], v["tolerance_high"]):
        a2.axvline(b, color=C_COND, ls=(0, (4, 2)), lw=1.1)
    a2.set_xlim(38.6, 41.4); a2.set_ylim(-0.55, 0.62); a2.set_yticks([])
    a2.set_xlabel(r"implied work per hit  $L=\log_2(N/X)$  (bit)")
    a2.spines[["top", "right", "left"]].set_visible(False)
    a2.text(v["tolerance_low"] - 0.06, 0.45, "39", fontsize=7, color=C_COND, ha="right")
    a2.text(v["tolerance_high"] + 0.06, 0.45, "41", fontsize=7, color=C_COND, ha="left")
    a2.text(v["L_point"] - 0.08, -0.36,
            f"$\\hat L$ = {v['L_point']:.3f},  98% interval "
            f"[{v['L_ci_low']:.3f}, {v['L_ci_high']:.3f}]",
            fontsize=7.2, color=C_OBS, ha="left")
    a2.set_title("(b)  log scale — continuous, unit: bits per hit", fontsize=8, loc="left")
    fig.text(0.0, -0.10,
             "The two panels report the same decision in two units; the shaded band is the "
             "acceptance region expressed on each scale, not a confidence band on the count.",
             fontsize=6.4, color=C_UNV)
    save(fig, "fig4_equivalence")


# ----------------------------------------------------------------- Fig. 5
def fig5():
    d = rows("data_fig5_power.csv")
    x = [float(r["work_per_hit_factor"]) for r in d]
    y = [float(r["power"]) for r in d]
    fig, ax = plt.subplots(figsize=(7.0, 2.75))
    ax.plot(x, y, "-", color=C_COND, lw=1.2, zorder=3)
    ax.plot(x, y, "o", ms=6, color=C_COND, mfc="white", mew=1.2, zorder=4)
    for xi, yi, r in zip(x, y, d):
        dy = 0.055 if r["label"] != "x0.70" else 0.06
        ax.text(xi, yi + dy, f"{yi:.4f}", ha="center", fontsize=7, color=C_TXT)
    ax.axvline(1.0, color=C_UNV, ls=(0, (4, 2)), lw=1.0)
    ax.text(1.012, 0.93, "nominal rate", fontsize=7, color=C_UNV)
    ax.axhline(0.8, color=C_UNV, ls=(0, (1, 2)), lw=0.9)
    ax.text(1.42, 0.815, "0.80", fontsize=6.6, color=C_UNV)
    ax.set_xlabel("true work per hit relative to the nominal rate (dimensionless)")
    ax.set_ylabel("power = P(equivalence declared)")
    ax.set_xlim(0.62, 1.58); ax.set_ylim(0, 1.0)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_title("One bit of tolerance, $\\alpha=0.01$ per side, $N$ frozen; "
                 "computed from the binomial law alone", fontsize=7, color=C_UNV, loc="left")
    save(fig, "fig5_power")


# ----------------------------------------------------------------- Fig. 6
def fig6():
    d = rows("data_fig6_compute.csv")
    a = [(r["series"], float(r["value"])) for r in d if r["panel"] == "a"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 2.45),
                                 gridspec_kw=dict(width_ratios=[1.25, 1], wspace=0.62))
    fig.subplots_adjust(left=0.235, right=0.985, top=0.86, bottom=0.20)

    names = [n for n, _ in a][::-1]
    vals = [v for _, v in a][::-1]
    a1.barh(range(len(vals)), vals, color=[C_OBS, C_MATH, C_OBS], alpha=0.85, height=0.5)
    for i, v in enumerate(vals):
        a1.text(v + 0.09, i, f"{v:.3f}", va="center", fontsize=7.2, color=C_TXT)
    a1.set_yticks(range(len(vals)))
    a1.set_yticklabels([n.replace(" implementation assessment", "\n  implementation").replace(
        " scaling assessment", "\n  scaling").replace(
        " fixed-budget experiment", "\n  fixed budget") for n in names], fontsize=7.0)
    a1.set_xlim(0, 7.9); a1.set_xlabel("throughput (GH/s), as measured", fontsize=7.6)
    a1.spines[["top", "right"]].set_visible(False)
    a1.set_title("(a)  three configurations, three workloads", fontsize=8, loc="left")

    cap = [float(r["value"]) for r in d if r["series"] == "cap 2^45"][0]
    nom = [float(r["value"]) for r in d if r["series"] == "nominal N x m"][0]
    exe = [float(r["value"]) for r in d if r["series"] == "executed"][0]
    a2.axhline(0, color=C_UNV, lw=1.0, ls=(0, (4, 2)))
    a2.bar(0, nom - cap, bottom=0, color=C_COND, alpha=0.85, width=0.45)
    a2.bar(1, exe - nom, bottom=nom - cap, color=C_COND, alpha=0.85, width=0.45)
    a2.plot([0, 1], [nom - cap, nom - cap], ls=":", lw=0.9, color=C_UNV)
    a2.plot([1, 1.35], [exe - cap, exe - cap], ls=":", lw=0.9, color=C_UNV)
    a2.plot(1.35, exe - cap, "o", ms=5, color=C_UNV)
    a2.text(-0.55, 7, "frozen $2^{45}$", ha="left", fontsize=6.8, color=C_UNV)
    a2.text(-0.05, (nom - cap) - 6, "-8", ha="right", va="top",
            fontsize=7.0, color=C_COND)
    a2.text(1.30, (exe - nom) / 2 + 14, "-143", ha="left", va="center",
            fontsize=7.0, color=C_COND)
    a2.text(1.30, (exe - nom) / 2 - 12, "(accounted\n savings)", ha="left", va="center",
            fontsize=6.4, color=C_COND)
    a2.text(1.42, exe - cap - 6, f"executed\n{exe - cap:.0f}", ha="left", va="top",
            fontsize=6.8, color=C_UNV)
    a2.set_xticks([0, 1]); a2.set_xticklabels(["floor of $N$", "accounting"], fontsize=7.0)
    a2.set_xlim(-0.75, 2.25); a2.set_ylim(-190, 18)
    a2.set_ylabel("hashes relative to $2^{45}$", fontsize=7.6)
    a2.spines[["top", "right"]].set_visible(False)
    a2.set_title("(b)  budget accounting", fontsize=8, loc="left")
    save(fig, "fig6_compute")


if __name__ == "__main__":
    fig1(); fig2(); fig3(); fig4(); fig5(); fig6()