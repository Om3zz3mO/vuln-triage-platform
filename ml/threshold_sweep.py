import numpy as np
import pandas as pd

import text_utils  # noqa: F401
from common import ROOT
from features import cutoff_for_budget
from train_tfidf import to_md

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
BUDGETS = (0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5)
AUDIT_N = 200


def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def main() -> None:
    ds = pd.read_parquet(PROC / "dataset.parquet", columns=["cve", "split", "label"])
    test = ds[ds["split"] == "test"][["cve", "label"]]
    t = (test.merge(pd.read_parquet(PROC / "preds_final_lr.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "test_epss.parquet")[["cve", "early_kev"]], on="cve"))
    assert len(t) == len(test)
    s, y = t["score"].to_numpy(), t["label"].to_numpy()
    early = t["early_kev"].fillna(False).to_numpy(dtype=bool)

    rows = []
    for view, mask in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
        ym = y[mask]
        for b in BUDGETS:
            flagged = (s >= cutoff_for_budget(s, b))[mask]
            tp = int((flagged & (ym == 1)).sum())
            fn = int((~flagged & (ym == 1)).sum())
            dismissed = int((~flagged).sum())
            rlo, rhi = wilson(tp, tp + fn)
            mlo, mhi = wilson(fn, dismissed)
            rows.append({
                "view": view, "budget": b, "flagged": int(flagged.sum()),
                "precision": tp / max(flagged.sum(), 1), "recall": tp / (tp + fn),
                "recall CI": f"{rlo:.2f}-{rhi:.2f}", "missed": fn, "dismissed": dismissed,
                "miss rate % (dismissed)": 100 * fn / dismissed,
                "miss CI %": f"{100 * mlo:.3f}-{100 * mhi:.3f}",
                f"expected misses in {AUDIT_N} random audits": AUDIT_N * fn / dismissed})
    table = pd.DataFrame(rows)
    print(table.round(4).to_string(index=False))

    out = ("# Threshold sweep (TF-IDF + logistic regression, product-free)\n\n"
           "Cutoffs are score quantiles over all test CVEs, so a budget is a review capacity (share of CVEs "
           "flagged), not a threshold tuned on labels. 'miss rate' = missed positives / dismissed CVEs; it is "
           "the false-negative rate among dismissed items that the audit loop must estimate. Intervals are "
           "Wilson 95%. The last column is the expected number of positives in a uniform random sample of "
           f"{AUDIT_N} dismissed CVEs.\n\n{to_md(table.assign(precision=table['precision'].round(4), recall=table['recall'].round(3)))}\n")
    (DOCS / "threshold_sweep.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()