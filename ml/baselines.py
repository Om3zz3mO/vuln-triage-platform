import re
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve

from common import RAW, ROOT

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

EPSS_DIR = RAW / "epss"
DOCS = ROOT / "docs"
KS = (100, 250, 500, 1000)


def list_snapshots() -> list[tuple[np.datetime64, Path]]:
    snaps = []
    for p in EPSS_DIR.glob("epss_scores-*.csv.gz"):
        m = re.search(r"(\d{4}-\d{2}-\d{2})", p.name)
        snaps.append((np.datetime64(m.group(1), "D"), p))
    return sorted(snaps, key=lambda s: s[0])


def load_snapshot(path) -> pd.Series:
    # first line is a "#model_version:..." comment
    return pd.read_csv(path, comment="#", usecols=["cve", "epss"]).drop_duplicates("cve").set_index("cve")["epss"]


def attach_epss(test: pd.DataFrame) -> pd.DataFrame:
    """Score each CVE with the first snapshot on or after its publication date.
    If the CVE is not in that snapshot yet, fall back to the next two."""
    snaps = list_snapshots()
    dates = np.array([d for d, _ in snaps], dtype="datetime64[D]")
    pub = test["published"].dt.tz_convert("UTC").dt.tz_localize(None).to_numpy().astype("datetime64[D]")
    base = np.searchsorted(dates, pub, side="left")

    epss = np.full(len(test), np.nan)
    used = np.full(len(test), np.datetime64("NaT", "D"))
    for k in range(3):
        idx = base + k
        todo = np.isnan(epss) & (idx < len(snaps))
        for i in np.unique(idx[todo]):
            rows = todo & (idx == i)
            s = load_snapshot(snaps[i][1])
            vals = test.loc[rows, "cve"].map(s).to_numpy(dtype=float)
            epss[rows] = vals
            hit = rows.copy()
            hit[rows] = ~np.isnan(vals)
            used[hit] = dates[i]

    out = test.copy()
    out["epss"] = epss
    out["epss_snapshot"] = used
    out["epss_lag_days"] = (used - pub).astype("timedelta64[D]").astype(float)
    return out


def precision_at_k(y: np.ndarray, score: np.ndarray, k: int) -> float:
    rng = np.random.default_rng(0)  # random tie-breaking, fixed seed
    order = np.lexsort((rng.random(len(score)), -score))
    return float(y[order[:k]].mean())


def evaluate(name: str, y: np.ndarray, score: np.ndarray | None) -> dict:
    row = {"model": name}
    if score is None:  # random baseline
        row["PR-AUC"] = y.mean()
        return row
    row["PR-AUC"] = average_precision_score(y, score)
    for k in KS:
        row[f"P@{k}"] = precision_at_k(y, score, k)
    row["P@R"] = precision_at_k(y, score, int(y.sum()))  # R = number of positives
    return row


def main() -> None:
    df = pd.read_parquet(ROOT / "data" / "processed" / "dataset.parquet")
    test = attach_epss(df[df["split"] == "test"].reset_index(drop=True))
    y = test["label"].to_numpy()
    base_rate = y.mean()
    cvss = test["cvss_score"].fillna(-1).to_numpy()
    epss = test["epss"].fillna(0).to_numpy()

    # positives already in KEV on/before the EPSS snapshot used for them
    snap = pd.to_datetime(test["epss_snapshot"]).dt.tz_localize("UTC")
    early = ((y == 1) & (test["kev_date_added"] <= snap)).to_numpy()
    keep = ~early
    test["early_kev"] = early

    n_missing = int(test["epss"].isna().sum())
    print(f"Test CVEs: {len(test)}, positives: {int(y.sum())}, base rate: {base_rate:.4%}")
    print(f"EPSS missing (scored 0): {n_missing} (positives among them: {int(((y == 1) & test['epss'].isna()).sum())})")
    print(f"EPSS snapshot lag in days: median {test['epss_lag_days'].median():.0f}, max {test['epss_lag_days'].max():.0f}")
    print(f"Positives already in KEV on/before their EPSS snapshot: {int(early.sum())} of {int(y.sum())}")

    full = pd.DataFrame([
        evaluate("Random (all positives)", y, None),
        evaluate("CVSS (all positives)", y, cvss),
        evaluate("EPSS (all positives)", y, epss),
    ])
    yk = y[keep]
    fair = pd.DataFrame([
        evaluate("Random (excl. early-KEV)", yk, None),
        evaluate("CVSS (excl. early-KEV)", yk, cvss[keep]),
        evaluate("EPSS (excl. early-KEV)", yk, epss[keep]),
    ])
    table = pd.concat([full, fair], ignore_index=True)

    flagged = cvss >= 9
    tp = int((flagged & (y == 1)).sum())
    op = (f"CVSS >= 9 flags {int(flagged.sum())} CVEs ({flagged.mean():.1%}): "
          f"precision {tp / max(flagged.sum(), 1):.2%}, recall {tp / y.sum():.2%}")
    print("\n" + table.round(4).to_string(index=False))
    print("\n" + op)

    # reusable by later model evaluation
    test[["cve", "epss", "epss_snapshot", "epss_lag_days", "early_kev"]].to_parquet(
        ROOT / "data" / "processed" / "test_epss.parquet", index=False)

    DOCS.mkdir(exist_ok=True)
    fig, ax = plt.subplots(figsize=(6.5, 5))
    for name, yy, s, style in (
        ("CVSS", y, cvss, "-"),
        ("EPSS", y, epss, "-"),
        ("EPSS excl. early-KEV", yk, epss[keep], "--"),
    ):
        p, r, _ = precision_recall_curve(yy, s)
        ax.plot(r, p, style, label=f"{name} (AP={average_precision_score(yy, s):.3f})")
    ax.axhline(base_rate, color="gray", linestyle=":", label=f"Random ({base_rate:.2%})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Baselines on test set (published 2024-01 to 2025-06)")
    ax.set_ylim(0, 1.02)
    ax.legend()
    fig.tight_layout()
    fig.savefig(DOCS / "baseline_pr_curve.png", dpi=150)

    cols = list(table.columns)
    md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in table.iterrows():
        md.append("| " + " | ".join(r[c] if isinstance(r[c], str) else (f"{r[c]:.4f}" if pd.notna(r[c]) else "") for c in cols) + " |")
    note = (f"\nTest set: {len(test)} CVEs, {int(y.sum())} positives ({base_rate:.3%}). {op}. "
            f"EPSS missing for {n_missing} CVEs (scored 0). EPSS snapshot lag: median "
            f"{test['epss_lag_days'].median():.0f} days, max {test['epss_lag_days'].max():.0f}. "
            f"{int(early.sum())} positives were already in KEV on or before their EPSS snapshot; "
            f"the 'excl. early-KEV' rows drop them ({int(yk.sum())} positives remain, "
            f"{len(yk)} CVEs). P@R = precision at k = number of positives. Ties broken randomly (seed 0).\n")
    (DOCS / "baselines.md").write_text("# Baseline results\n\n" + "\n".join(md) + "\n" + note, encoding="utf-8")


if __name__ == "__main__":
    main()