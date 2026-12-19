import json

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from baselines import evaluate
from common import ROOT
from train_tfidf import to_md

PROC = ROOT / "data" / "processed"
TR = PROC / "transformers"
DOCS = ROOT / "docs"
N_BOOT = 300


def vendors(s: str) -> set:
    return {p.split(":")[0] for p in s.split("|") if p}


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    train = df[df["split"] == "train"]
    pos_vendors = set().union(*train.loc[train["label"] == 1, "products"].map(vendors))
    test = df[df["split"] == "test"][["cve", "label", "products", "cvss_score"]]

    t = (test.merge(pd.read_parquet(PROC / "preds_tfidf_lr.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "preds_gb.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]], on="cve"))
    scores = {"CVSS": t["cvss_score"].fillna(-1).to_numpy(), "EPSS": t["epss"].fillna(0).to_numpy(),
              "TF-IDF+LR": t["score_tfidf_lr"].to_numpy(), "Grad. boosting": t["score_gb"].to_numpy()}
    metas = {}
    for p in sorted(TR.glob("*.csv")):
        key = p.stem
        t = t.merge(pd.read_csv(p).rename(columns={"score": f"s_{key}"}), on="cve")
        scores[f"Text-only {key}"] = t[f"s_{key}"].to_numpy()
        metas[key] = json.loads((TR / f"{key}.json").read_text())
    assert len(t) == len(test)
    # re-take arrays after merges so every score lines up with t
    scores["CVSS"] = t["cvss_score"].fillna(-1).to_numpy()
    scores["EPSS"] = t["epss"].fillna(0).to_numpy()
    scores["TF-IDF+LR"] = t["score_tfidf_lr"].to_numpy()
    scores["Grad. boosting"] = t["score_gb"].to_numpy()
    for key in metas:
        scores[f"Text-only {key}"] = t[f"s_{key}"].to_numpy()

    y = t["label"].to_numpy()
    early = t["early_kev"].fillna(False).to_numpy(dtype=bool)
    rng = np.random.default_rng(0)

    rows, diffs = [], []
    for view, mask in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
        yy = y[mask]
        idx = [rng.integers(0, len(yy), len(yy)) for _ in range(N_BOOT)]
        idx = [i for i in idx if yy[i].sum() > 0]
        boot = {n: np.array([average_precision_score(yy[i], s[mask][i]) for i in idx]) for n, s in scores.items()}
        rows.append({"model": f"Random ({view})", "PR-AUC": yy.mean()})
        for n, s in scores.items():
            r = evaluate(n, yy, s[mask])
            lo, hi = np.percentile(boot[n], [2.5, 97.5])
            rows.append({"model": f"{n} ({view})", "PR-AUC": r["PR-AUC"], "CI low": lo, "CI high": hi,
                         "P@100": r["P@100"], "P@R": r["P@R"]})
        for n in scores:
            if n.startswith("Text-only"):
                d = boot["EPSS"] - boot[n]
                lo, hi = np.percentile(d, [2.5, 97.5])
                diffs.append({"view": view, "EPSS minus": n, "mean": d.mean(), "CI low": lo, "CI high": hi})
    table, paired = pd.DataFrame(rows), pd.DataFrame(diffs)

    v = t["products"].map(vendors)
    group = np.where(v.map(len) == 0, "no product data",
                     np.where(v.map(lambda s: bool(s & pos_vendors)), "vendor seen", "vendor not seen"))
    vr = []
    for n, s in scores.items():
        if n == "CVSS":
            continue
        pct = pd.Series(s).rank(pct=True).to_numpy()
        top = s >= np.sort(s)[-1000]
        for grp in ("vendor seen", "vendor not seen"):
            m = (group == grp) & (y == 1)
            vr.append({"model": n, "positive group": grp, "positives": int(m.sum()),
                       "median percentile": float(np.median(pct[m])), "in top 1000": float(top[m].mean())})
    vendor = pd.DataFrame(vr)

    cost = pd.DataFrame([{
        "model": m["model"], "params (M)": m["params_M"], "sec/epoch": m["sec_per_epoch"],
        "peak GPU GB": m["peak_gpu_gb"], "best epoch": m["best_epoch"],
        "val PR-AUC (best)": max(m["val_pr_auc_by_epoch"]), "total min": m["total_min"],
        "non-finite losses": m["nonfinite_losses"]} for m in metas.values()]) if metas else pd.DataFrame()

    for name, d in (("results", table), ("EPSS vs text-only (paired)", paired), ("vendor familiarity", vendor), ("cost", cost)):
        print(f"\n== {name} ==\n" + d.round(4).to_string(index=False))

    out = ("# Model comparison, including text-only transformers\n\n"
           f"## Test results (bootstrap 95% CIs, {N_BOOT} resamples)\n\n{to_md(table)}\n\n"
           f"## EPSS minus each text-only transformer (paired)\n\n{to_md(paired)}\n\n"
           f"An EPSS lead is only supported if the interval excludes 0.\n\n"
           f"## Vendor familiarity (test positives)\n\n{to_md(vendor)}\n\n"
           f"## Cost and training details\n\n{to_md(cost)}\n\n"
           "All transformers: identical seed, max length 256, 3 epochs, batch size 32, learning rate 3e-5, "
           "all train positives plus 20,000 fresh random negatives per epoch, input = scrubbed description only. "
           "Epoch chosen on the 2023 validation split, then retrained on all of train. Hyperparameters were "
           "not tuned per model, so a model whose optimum differs from these settings is disadvantaged.\n")
    (DOCS / "transformer_comparison.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()