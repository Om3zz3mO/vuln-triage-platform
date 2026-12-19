import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from common import ROOT
from train_tfidf import to_md

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
N_BOOT = 300


def vendors(s: str) -> set:
    return {p.split(":")[0] for p in s.split("|") if p}


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    train = df[df["split"] == "train"]
    test = df[df["split"] == "test"][["cve", "label", "products", "cvss_score"]]
    pos_vendors = set().union(*train.loc[train["label"] == 1, "products"].map(vendors))

    t = (test.merge(pd.read_parquet(PROC / "preds_tfidf_lr.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "preds_gb.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]], on="cve"))
    assert len(t) == len(test)
    y = t["label"].to_numpy()
    early = t["early_kev"].fillna(False).to_numpy(dtype=bool)
    scores = {"EPSS": t["epss"].fillna(0).to_numpy(), "TF-IDF+LR": t["score_tfidf_lr"].to_numpy(),
              "Grad. boosting": t["score_gb"].to_numpy()}

    # 1. paired bootstrap of PR-AUC differences
    rng = np.random.default_rng(0)
    pairs = [("EPSS", "Grad. boosting"), ("EPSS", "TF-IDF+LR"), ("Grad. boosting", "TF-IDF+LR")]
    rows = []
    for view, mask in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
        yy = y[mask]
        ss = {k: v[mask] for k, v in scores.items()}
        diffs = {p: [] for p in pairs}
        for _ in range(N_BOOT):
            i = rng.integers(0, len(yy), len(yy))
            if yy[i].sum() == 0:
                continue
            ap = {k: average_precision_score(yy[i], s[i]) for k, s in ss.items()}
            for a, b in pairs:
                diffs[(a, b)].append(ap[a] - ap[b])
        for (a, b), d in diffs.items():
            d = np.array(d)
            lo, hi = np.percentile(d, [2.5, 97.5])
            rows.append({"view": view, "difference (PR-AUC)": f"{a} - {b}", "mean": d.mean(),
                         "CI low": lo, "CI high": hi, "share > 0": (d > 0).mean()})
    paired = pd.DataFrame(rows)
    print(paired.round(4).to_string(index=False))

    # 2. positives grouped by whether their vendor was seen with a training positive
    v = t["products"].map(vendors)
    group = np.where(v.map(len) == 0, "no product data",
                     np.where(v.map(lambda s: bool(s & pos_vendors)), "vendor seen in train positives",
                              "vendor not seen in train positives"))
    t["group"] = group
    g = t.groupby("group").agg(cves=("cve", "size"), positives=("label", "sum"))
    g["base_rate_%"] = (g["positives"] / g["cves"] * 100).round(2)
    print("\n" + g.to_string())

    rows = []
    for name, s in scores.items():
        pct = pd.Series(s).rank(pct=True).to_numpy()  # percentile among all test CVEs
        top = s >= np.sort(s)[-1000]
        for grp in sorted(set(group)):
            m = (group == grp) & (y == 1)
            if m.sum() == 0:
                continue
            rows.append({"model": name, "positive group": grp, "positives": int(m.sum()),
                         "median percentile": float(np.median(pct[m])), "in top 1000": float(top[m].mean())})
    ranks = pd.DataFrame(rows)
    print("\n" + ranks.round(3).to_string(index=False))

    out = (f"# Robustness\n\n## Paired bootstrap differences ({N_BOOT} resamples, seed 0)\n\n{to_md(paired)}\n\n"
           f"A difference is only supported if its interval excludes 0.\n\n"
           f"## Test positives grouped by vendor familiarity\n\n```\n{g.to_string()}\n```\n\n{to_md(ranks)}\n\n"
           f"Median percentile: 1.0 means ranked highest among all test CVEs. 'Vendor seen' = any vendor of the "
           f"CVE appears in a training positive.\n")
    (DOCS / "robustness.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()