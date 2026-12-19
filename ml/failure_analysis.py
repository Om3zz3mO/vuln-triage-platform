import numpy as np
import pandas as pd

import text_utils  # noqa: F401
from common import ROOT
from features import cutoff_for_budget

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
BUDGET = 0.05
N_CASES = 40


def band(x):
    if pd.isna(x):
        return "missing"
    return ">=9" if x >= 9 else "7-8.9" if x >= 7 else "<7"


def md(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(f"{v:.3f}" if isinstance(v, float) else str(v) for v in r) + " |")
    return "\n".join(lines)


def recall_by(pos: pd.DataFrame, col: str) -> pd.DataFrame:
    g = pos.groupby(col).agg(positives=("flagged", "size"), caught=("flagged", "sum")).reset_index()
    g[col] = g[col].astype(str)
    g["recall"] = g["caught"] / g["positives"]
    return g


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    test = df[df["split"] == "test"]
    t = (test.merge(pd.read_parquet(PROC / "preds_final_lr.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]], on="cve"))
    assert len(t) == len(test)
    cutoff = cutoff_for_budget(t["score"].to_numpy(), BUDGET)
    t["flagged"] = t["score"] >= cutoff
    t["pct"] = t["score"].rank(pct=True) * 100
    t["early_kev"] = t["early_kev"].fillna(False).astype(bool)
    t["cvss_band"] = t["cvss_score"].map(band)
    t["quarter"] = t["published"].dt.tz_convert(None).dt.to_period("Q").astype(str)
    pos = t[t["label"] == 1]

    print(f"Budget {BUDGET:.0%}: cutoff {cutoff:.3f}; positives {len(pos)}, caught {int(pos['flagged'].sum())}")
    tables = {}
    for col in ("early_kev", "cvss_band", "quarter"):
        tables[f"Recall by {col}"] = recall_by(pos, col)
    fl = t[t["flagged"]].groupby("cvss_band").agg(flagged=("cve", "size"), positives=("label", "sum")).reset_index()
    fl["precision"] = fl["positives"] / fl["flagged"]
    tables["Precision among flagged, by CVSS band"] = fl

    epss_cut = cutoff_for_budget(t["epss"].fillna(0).to_numpy(), BUDGET)
    missed = pos[~pos["flagged"]]
    rescued = int((missed["epss"].fillna(0) >= epss_cut).sum())
    rescued_late = int(((missed["epss"].fillna(0) >= epss_cut) & ~missed["early_kev"]).sum())
    note = (f"Of {len(missed)} positives missed by the model at the {BUDGET:.0%} budget, {rescued} are in EPSS's own "
            f"top {BUDGET:.0%} ({rescued_late} of them not early-KEV).")
    print(note)
    for name, tb in tables.items():
        print(f"\n{name}\n" + tb.round(3).to_string(index=False))

    keep = ["cve", "label", "score", "pct", "published", "kev_date_added", "early_kev", "cvss_score", "cwes", "epss"]
    worst_pos = missed.sort_values("score").head(N_CASES)
    worst_neg = t[t["label"] == 0].sort_values("score", ascending=False).head(N_CASES)
    cases = pd.concat([worst_pos.assign(kind="missed positive"), worst_neg.assign(kind="top-scored negative")])
    cases = cases[["kind"] + keep + ["description"]].assign(description=lambda d: d["description"].str.slice(0, 300))
    cases.to_csv(PROC / "failure_cases.csv", index=False)  # gitignored: pick a few examples by hand

    print("\nLowest-ranked positives:")
    for r in worst_pos.head(10).itertuples():
        print(f"  {r.cve} pct={r.pct:.1f} cvss={r.cvss_score} early={r.early_kev} | {r.description[:160]}")
    print("\nHighest-ranked negatives:")
    for r in worst_neg.head(10).itertuples():
        print(f"  {r.cve} pct={r.pct:.1f} cvss={r.cvss_score} epss={r.epss:.3f} | {r.description[:160]}")

    out = (f"# Failure analysis (serving model, {BUDGET:.0%} review budget)\n\n{note}\n\n" +
           "\n\n".join(f"## {n}\n\n{md(tb)}" for n, tb in tables.items()) + "\n")
    (DOCS / "failure_analysis.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()