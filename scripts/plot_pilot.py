"""Render the paper figure from the published aggregate CSV."""

from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd


def main():
    data = pd.read_csv("docs/results/metadata_stress.csv")
    selected = data[
        (data.protocol == "research_runs")
        & (data.dataset == "unsw_nb15")
        & data.missing_fraction.notna()
    ]
    curve = selected.groupby(["fusion", "missing_fraction"]).macro_f1.mean()
    fig, ax = plt.subplots(figsize=(6.4, 3.8), layout="constrained")
    for mode, color, marker in [
        ("early", "#225db0", "o"),
        ("intermediate", "#9c5a0a", "s"),
        ("late", "#7754a4", "D"),
        ("attention", "#167668", "^"),
    ]:
        series = curve.loc[mode]
        ax.plot(series.index * 100, series.values, label=mode.title(), marker=marker, color=color)
    base = pd.read_csv("docs/results/runs.csv")
    base = base[
        (base.dataset == "unsw_nb15") & (base.model == "transformer") & (base.fusion == "none")
    ]
    ax.axhline(base.macro_f1.mean(), ls="--", lw=1.3, color="#46536b", label="Traffic only")
    ax.set(
        xlabel="Metadata cells masked (%)",
        ylabel="Held-out macro F1",
        xticks=[0, 10, 25, 50, 75, 100],
        ylim=(0.35, 0.76),
    )
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.2)
    ax.legend(ncol=3, frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.22))
    fig.savefig(Path("paper/pilot.png"), dpi=220)
    plt.close(fig)


if __name__ == "__main__":
    main()
