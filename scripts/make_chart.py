#!/usr/bin/env python3
"""
Generate publication-grade 2x2 dark-theme benchmark chart for
Mainnet Slot PQ Pubkey Deduplication (ML-DSA-44 and FN-DSA-512).
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT_DIR = Path(__file__).resolve().parent.parent
with (OUT_DIR / "results.json").open() as f:
    data = json.load(f)

BG = "#0b0f17"
PANEL = "#121826"
BORDER = "#253248"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
GRID = "#1e293b"

C_ML = "#f97316"
C_FN = "#10b981"
C_BLUE = "#38bdf8"
C_PURPLE = "#a78bfa"
C_AMBER = "#f59e0b"

plt.rcParams.update({
    "figure.facecolor": BG,
    "axes.facecolor": PANEL,
    "axes.edgecolor": BORDER,
    "axes.labelcolor": TEXT,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "text.color": TEXT,
    "grid.color": GRID,
    "grid.linewidth": 0.7,
    "font.family": "DejaVu Sans",
})

fig, axes = plt.subplots(2, 2, figsize=(15.5, 10.2), dpi=200)
fig.subplots_adjust(left=0.065, right=0.97, top=0.875, bottom=0.085, wspace=0.22, hspace=0.32)

ds = data["dataset"]
rep = data["repetition"]
benches = {(b["scheme"], b["scope"]): b for b in data["benchmarks"]}

fig.suptitle(
    "Solana Mainnet PQ Pubkey Deduplication: Live Turbine Bandwidth & TPS Ceiling",
    fontsize=16.5, fontweight="bold", color=TEXT, y=0.962
)
fig.text(
    0.5, 0.922,
    f"28 contiguous finalized mainnet slots ({ds['slot_range'][0]:,} to {ds['slot_range'][1]:,}) | "
    f"{ds['total_txs']:,} non-vote txs (0 vote txs) | 200ms slots (5/sec) | Compiled Rust --release",
    ha="center", fontsize=10.5, color=MUTED
)

# --- Panel 1: Signer Repetition Across 28 Contiguous Slots ---
ax1 = axes[0, 0]
rows = rep["per_slot_breakdown"]
x_idx = np.arange(len(rows))
rates = [r["dedup_rate_pct"] for r in rows]
top10 = [r["top10_share_pct"] for r in rows]

bars = ax1.bar(x_idx, rates, color=C_BLUE, alpha=0.82, width=0.72, label="Slot Pubkey Dedup Rate (%)")
ax1.plot(x_idx, top10, color=C_AMBER, marker="o", markersize=3.5, linewidth=1.8, label="Top-10 Signers Share (%)")
ax1.axhline(rep["per_slot_mean_pct"], color=C_FN, linestyle="--", linewidth=1.4,
            label=f"Mean Slot Dedup: {rep['per_slot_mean_pct']:.1f}% (p50: {rep['per_slot_p50_pct']:.1f}%)")

ax1.set_title("1. Empirical Signer Repetition Across 28 Real Mainnet Slots", fontsize=11.5, fontweight="bold", pad=10)
ax1.set_xlabel("Consecutive Slot Index (0 = slot 483,852,704)", fontsize=9.5)
ax1.set_ylabel("Share of Slot Signatures (%)", fontsize=9.5)
ax1.set_ylim(0, 72)
ax1.grid(axis="y", alpha=0.5)
ax1.legend(loc="upper right", fontsize=8.3, facecolor=PANEL, edgecolor=BORDER)

# --- Panel 2: Dedup Rate Scaling by Scope ---
ax2 = axes[0, 1]
scope_labels = ["Entry\n16 tx", "Entry\n32 tx", "Entry\n64 tx", "1 Slot\n(200ms)", "4 Slots\n(800ms)", "10 Slots\n(2.0s)", "20 Slots\n(4.0s)", "28 Slots\n(5.6s)"]
scope_vals = [
    rep["entry_16_dedup_pct"],
    rep["entry_32_dedup_pct"],
    rep["entry_64_dedup_pct"],
    rep["per_slot_mean_pct"],
    rep["window_4slot_dedup_pct"],
    rep["window_10slot_dedup_pct"],
    rep["window_20slot_dedup_pct"],
    rep["window_28slot_dedup_pct"],
]
bar_colors = [MUTED, MUTED, C_BLUE, C_FN, C_PURPLE, "#64748b", "#64748b", "#64748b"]
x2 = np.arange(len(scope_labels))
b2 = ax2.bar(x2, scope_vals, color=bar_colors, width=0.62, edgecolor=BORDER, linewidth=0.6)
for rect, val in zip(b2, scope_vals):
    ax2.text(rect.get_x() + rect.get_width() / 2, val + 1.4, f"{val:.1f}%",
             ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=TEXT)

ax2.set_title("2. Pubkey Deduplication Rate by Aggregation Scope", fontsize=11.5, fontweight="bold", pad=10)
ax2.set_xticks(x2)
ax2.set_xticklabels(scope_labels, fontsize=8.3)
ax2.set_ylabel("Duplicate PQ Pubkeys Eliminated (%)", fontsize=9.5)
ax2.set_ylim(0, 86)
ax2.grid(axis="y", alpha=0.5)

# --- Panel 3: Live Turbine Bandwidth at 5,000 TPS (32:32 FEC) ---
ax3 = axes[1, 0]
scopes = ["baseline", "entry_64", "slot", "leader_4slot"]
s_names = ["Baseline\n(No Dedup)", "Entry-Level\n(64 tx/entry)", "Slot-Level\n(200ms)", "4-Slot Leader\n(800ms)"]
x3 = np.arange(len(scopes))
w = 0.36

ml_mbps = [next(t["turbine_mbps_fec_32_32"] for t in benches[("mldsa44", s)]["tps_scaling"] if t["tps"] == 5000) for s in scopes]
fn_mbps = [next(t["turbine_mbps_fec_32_32"] for t in benches[("fndsa512", s)]["tps_scaling"] if t["tps"] == 5000) for s in scopes]

r_ml = ax3.bar(x3 - w / 2, ml_mbps, width=w, color=C_ML, label="ML-DSA-44 (0x01, 1,312B pk)")
r_fn = ax3.bar(x3 + w / 2, fn_mbps, width=w, color=C_FN, label="FN-DSA-512 (0x02, 897B pk)")

for rect, val in zip(r_ml, ml_mbps):
    ax3.text(rect.get_x() + rect.get_width() / 2, val + 8, f"{val:.0f}",
             ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_ML)
for rect, val in zip(r_fn, fn_mbps):
    ax3.text(rect.get_x() + rect.get_width() / 2, val + 8, f"{val:.0f}",
             ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_FN)

ax3.set_title("3. Live Turbine Bandwidth at 5,000 TPS (32:32 FEC, 200ms Slots)", fontsize=11.5, fontweight="bold", pad=10)
ax3.set_xticks(x3)
ax3.set_xticklabels(s_names, fontsize=9)
ax3.set_ylabel("Live Turbine Bandwidth (Mbps)", fontsize=9.5)
ax3.set_ylim(0, 575)
ax3.grid(axis="y", alpha=0.5)
ax3.legend(loc="upper right", fontsize=8.5, facecolor=PANEL, edgecolor=BORDER)

# --- Panel 4: Max TPS Ceiling at 32,768 Data Shreds/Slot ---
ax4 = axes[1, 1]
ml_tps = [benches[("mldsa44", s)]["max_tps_ceiling_at_32k_shreds"] / 1000.0 for s in scopes]
fn_tps = [benches[("fndsa512", s)]["max_tps_ceiling_at_32k_shreds"] / 1000.0 for s in scopes]

r_ml4 = ax4.bar(x3 - w / 2, ml_tps, width=w, color=C_ML, label="ML-DSA-44 (0x01)")
r_fn4 = ax4.bar(x3 + w / 2, fn_tps, width=w, color=C_FN, label="FN-DSA-512 (0x02)")

for rect, val in zip(r_ml4, ml_tps):
    ax4.text(rect.get_x() + rect.get_width() / 2, val + 1.3, f"{val:.1f}k",
             ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_ML)
for rect, val in zip(r_fn4, fn_tps):
    ax4.text(rect.get_x() + rect.get_width() / 2, val + 1.3, f"{val:.1f}k",
             ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_FN)

ax4.set_title("4. Max TPS Ceiling at 32,768 Data Shreds/Slot (31.56 MB/slot)", fontsize=11.5, fontweight="bold", pad=10)
ax4.set_xticks(x3)
ax4.set_xticklabels(s_names, fontsize=9)
ax4.set_ylabel("Max Theoretical TPS Ceiling (thousands)", fontsize=9.5)
ax4.set_ylim(0, 88)
ax4.grid(axis="y", alpha=0.5)
ax4.legend(loc="upper left", fontsize=8.5, facecolor=PANEL, edgecolor=BORDER)

fig.text(
    0.5, 0.018,
    "Source: Real Solana mainnet-beta blocks (Dec 20, 2026) | Base payload: 1,006.4 B/tx (base64-sampled) | "
    "963 B data shred payload, 1,228 B UDP packet | Rust codec overhead: 0.39% of 200ms slot (FN-DSA-512 slot dedup)",
    ha="center", fontsize=8.8, color=MUTED
)

out_png = OUT_DIR / "pq_pubkey_dedup_benchmark.png"
fig.savefig(out_png, dpi=200, facecolor=BG)
print(f"Saved {out_png} ({out_png.stat().st_size / 1024:.1f} KB)")
