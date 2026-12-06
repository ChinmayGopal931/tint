#!/usr/bin/env python3
"""Draws the spike's figures from results.json into docs/img/ (SVG and PNG).

    python3 spikes/whir-leanpcs/charts.py

Every number comes from results.json, which records where each one was measured or reported.
"""
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent.parent / "docs" / "img"

# Light-mode tokens (a validated accent, recessive chrome, text inks).
ACCENT = "#257de0"
GRAY = "#a8a8a8"
INK = "#191919"
INK2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SURFACE = "#ffffff"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9,
    "axes.edgecolor": AXIS,
    "axes.labelcolor": INK2,
    "xtick.color": INK2,
    "ytick.color": INK2,
    "text.color": INK,
    "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE,
    "svg.fonttype": "none",
})


def chrome(ax, grid_axis):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_linewidth(1)
    ax.grid(axis=grid_axis, color=GRID, linewidth=1, linestyle="-")
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def compact(v, _pos=None):
    if v >= 1e6:
        return f"{v / 1e6:g}M"
    if v >= 1e3:
        return f"{v / 1e3:g}K"
    return f"{v:g}"


def gas_chart(routes, path):
    routes = sorted(routes, key=lambda r: r["gas"], reverse=True)
    fig, ax = plt.subplots(figsize=(8.4, 0.42 * len(routes) + 1.5), dpi=200)
    ys = range(len(routes))
    colors = [ACCENT if r["highlight"] else GRAY for r in routes]
    ax.barh(list(ys), [r["gas"] for r in routes], height=0.55, color=colors, edgecolor=SURFACE, linewidth=2)
    ax.set_xscale("log")
    ax.set_xlim(1e4, 4e7)
    ax.xaxis.set_major_locator(FixedLocator([1e4, 1e5, 1e6, 1e7]))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.xaxis.set_major_formatter(FuncFormatter(compact))
    ax.set_yticks(list(ys))
    ax.set_yticklabels([r["label"] for r in routes], color=INK)
    ax.invert_yaxis()
    for y, r in zip(ys, routes):
        ax.text(r["gas"] * 1.12, y, f'{r["gas"]:,}', va="center", ha="left", color=INK2, fontsize=8.5)
    chrome(ax, "x")
    ax.set_title("Gas to verify post-quantum (hash-based) spend proofs on Ethereum, log scale",
                 loc="left", color=INK, fontsize=10.5, pad=18)
    ax.text(0, -0.2, "Sources and accounting differ: see the table in docs/whir-leanpcs-spike.md.\n"
            "Blue: this spike, on the leanPCS prototype. Groth16 over BN254 shown for scale.",
            color=INK2, fontsize=7.5, ha="left", va="top", transform=ax.transAxes)
    fig.tight_layout()
    for ext in ("svg", "png"):
        fig.savefig(path.with_suffix("." + ext), bbox_inches="tight")
    plt.close(fig)


def scaling_chart(points, wasm_gib, path):
    points = sorted(points, key=lambda p: p["log_rows"])
    xs = [p["log_rows"] for p in points]
    fig, axes = plt.subplots(1, 2, figsize=(8.4, 3.2), dpi=200)
    panels = [
        (axes[0], [p["prover_s"] for p in points], "Prover time, seconds (median of 3)"),
        (axes[1], [p["peak_gib"] for p in points], "Peak memory, GiB (median of 3)"),
    ]
    for ax, ys, title in panels:
        ax.plot(xs, ys, color=ACCENT, linewidth=2, solid_capstyle="round", solid_joinstyle="round",
                marker="o", markersize=8, markerfacecolor=ACCENT, markeredgecolor=SURFACE, markeredgewidth=2)
        ax.set_xticks(xs)
        ax.set_xticklabels([f"$2^{{{x}}}$" for x in xs])
        ax.set_xlabel("circuit rows")
        ax.set_ylim(0, max(ys) * 1.25)
        chrome(ax, "y")
        ax.set_title(title, loc="left", color=INK, fontsize=10)
        ax.annotate(f"{ys[-1]:.1f}", (xs[-1], ys[-1]), textcoords="offset points", xytext=(-6, 8),
                    ha="right", color=INK2, fontsize=8.5)
    mem = axes[1]
    mem.axhline(wasm_gib, color=AXIS, linewidth=1)
    mem.text(xs[0], wasm_gib, f" {wasm_gib:g} GiB: wasm32's whole address space", va="bottom", ha="left",
             color=INK2, fontsize=7.5)
    mem.set_ylim(0, max(max(p["peak_gib"] for p in points), wasm_gib) * 1.25)
    fig.suptitle("Client-side cost of one leanPCS proof on an M1 Pro (Tint's real skew-MMR spend is the $2^{23}$ point)",
                 x=0.01, ha="left", color=INK, fontsize=10.5)
    fig.tight_layout()
    for ext in ("svg", "png"):
        fig.savefig(path.with_suffix("." + ext), bbox_inches="tight")
    plt.close(fig)


def main():
    data = json.loads((HERE / "results.json").read_text())
    OUT.mkdir(parents=True, exist_ok=True)
    gas_chart(data["verification_gas"], OUT / "verification-gas")
    scaling_chart(data["prover_scaling"], data["wasm32_limit_gib"], OUT / "prover-scaling")
    print("wrote", sorted(p.name for p in OUT.iterdir()))


if __name__ == "__main__":
    main()
