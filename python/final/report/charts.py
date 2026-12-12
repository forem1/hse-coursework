from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns


ORDER = ["low", "medium", "high", "critical"]


def save_charts(
    hot: pd.DataFrame,
    vulns: list[dict],
    output_dir: Path,
    lang: str = "ru",
    findings: list[dict] | None = None,
) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    sns.set_theme(style="whitegrid")
    ru = (lang or "ru").lower() == "ru"

    top_path = output_dir / "top_ips.png"
    fig, ax = plt.subplots(figsize=(8, 4))
    if hot is None or hot.empty:
        ax.text(0.5, 0.5, "нет данных" if ru else "no data", ha="center", va="center")
        ax.set_axis_off()
    else:
        plot_df = hot.head(5).copy()
        sns.barplot(data=plot_df, x="src_ip", y="score", ax=ax, color="#4c78a8")
        ax.set_title("Топ подозрительных src IP" if ru else "Top suspicious source IPs")
        ax.set_xlabel("src_ip")
        ax.set_ylabel("score")
        plt.xticks(rotation=25, ha="right")
    fig.tight_layout()
    fig.savefig(top_path, dpi=120)
    plt.close(fig)
    paths.append(top_path)

    cvss_path = output_dir / "cvss_hist.png"
    fig, ax = plt.subplots(figsize=(8, 4))
    scores = [float(v.get("cvss") or 0) for v in vulns]
    if not scores:
        ax.text(0.5, 0.5, "нет CVSS" if ru else "no CVSS data", ha="center", va="center")
        ax.set_axis_off()
    else:
        sns.histplot(scores, bins=min(8, max(3, len(scores))), ax=ax, color="#f58518")
        ax.set_title("Распределение CVSS" if ru else "CVSS distribution (filtered)")
        ax.set_xlabel("CVSS")
        ax.set_ylabel("count")
    fig.tight_layout()
    fig.savefig(cvss_path, dpi=120)
    plt.close(fig)
    paths.append(cvss_path)

    # block A: threats by risk level
    levels_path = output_dir / "risk_levels.png"
    fig, ax = plt.subplots(figsize=(8, 4))
    levels = [str(f.get("risk_level") or "low").lower() for f in (findings or [])]
    if not levels:
        ax.text(
            0.5,
            0.5,
            "нет уровней риска" if ru else "no risk levels",
            ha="center",
            va="center",
        )
        ax.set_axis_off()
    else:
        counts = {k: 0 for k in ORDER}
        for lv in levels:
            if lv in counts:
                counts[lv] += 1
            else:
                counts["low"] += 1
        plot_df = pd.DataFrame(
            {"risk_level": ORDER, "count": [counts[k] for k in ORDER]}
        )
        sns.barplot(
            data=plot_df,
            x="risk_level",
            y="count",
            ax=ax,
            color="#54a24b",
            order=ORDER,
        )
        ax.set_title(
            "Угрозы по уровню риска" if ru else "Threats by risk level"
        )
        ax.set_xlabel("risk_level")
        ax.set_ylabel("count")
    fig.tight_layout()
    fig.savefig(levels_path, dpi=120)
    plt.close(fig)
    paths.append(levels_path)

    return paths
