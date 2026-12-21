import warnings
from collections import Counter

import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

from baselines import evaluate
from common import ROOT
from text_utils import scrub
from train_gb import CAT_KEYS, GRID, VAL_START, build, parse_vec
from train_tfidf import meta_tokens, to_md

warnings.filterwarnings("ignore", category=FutureWarning)

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
N_BOOT = 200


def boot(y, scores, seed=0):
    rng = np.random.default_rng(seed)
    idx = [i for i in (rng.integers(0, len(y), len(y)) for _ in range(N_BOOT)) if y[i].sum() > 0]
    return {k: np.array([average_precision_score(y[i], s[i]) for i in idx]) for k, s in scores.items()}


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    df["desc"] = df["description"].fillna("").map(scrub).str.lower()
    cats = {k: sorted({d[k] for d in map(parse_vec, df["cvss_vector"]) if k in d}) for k in CAT_KEYS}
    train = df[df["split"] == "train"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)
    ytr = train["label"].to_numpy()
    fit = (train["published"] < VAL_START).to_numpy()
    val = ~fit

    # ---- gradient boosting without product/vendor features
    cwe_top = [c for c, _ in Counter(c for s in train["cwes"] for c in set(s.split("|")) if c).most_common(60)]
    Xtr, names, cat_mask = build(train, cats, cwe_top, [])
    Xte, _, _ = build(test, cats, cwe_top, [])
    keep = np.array([not (n in ("n_vendors", "n_products") or n.startswith("vendor_")) for n in names])
    Xtr, Xte, cat_mask = Xtr[:, keep], Xte[:, keep], cat_mask[keep]
    print(f"GB product-free features: {keep.sum()} (dropped {int((~keep).sum())})")

    def make(cfg):
        return HistGradientBoostingClassifier(max_iter=300, min_samples_leaf=50, l2_regularization=1.0,
                                              categorical_features=cat_mask, early_stopping=False,
                                              random_state=0, **cfg)

    best = None
    for cfg in GRID:
        ap = average_precision_score(ytr[val], make(cfg).fit(Xtr[fit], ytr[fit]).predict_proba(Xtr[val])[:, 1])
        print(f"  GB {cfg}: validation PR-AUC {ap:.4f}")
        if best is None or ap > best[0]:
            best = (ap, cfg)
    gb_np = make(best[1]).fit(Xtr, ytr).predict_proba(Xte)[:, 1]
    print(f"GB best: {best[1]}")

    # ---- TF-IDF + LR without product tokens (text + CVSS + CWE)
    meta_tr = [meta_tokens(r) for r in train.assign(products="").itertuples(index=False)]
    meta_te = [meta_tokens(r) for r in test.assign(products="").itertuples(index=False)]
    txt_tr = train["description"].fillna("").map(scrub)
    txt_te = test["description"].fillna("").map(scrub)
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, max_features=200_000, sublinear_tf=True,
                         stop_words="english", dtype=np.float32)
    mv = TfidfVectorizer(token_pattern=r"\S+", min_df=3, sublinear_tf=True, dtype=np.float32)
    Ltr = sp.hstack([tv.fit_transform(txt_tr), mv.fit_transform(meta_tr)]).tocsr()
    Lte = sp.hstack([tv.transform(txt_te), mv.transform(meta_te)]).tocsr()
    best = None
    for cw in ("balanced", None):
        for C in (0.3, 1, 3):
            m = LogisticRegression(C=C, class_weight=cw, solver="liblinear", max_iter=300).fit(Ltr[fit], ytr[fit])
            ap = average_precision_score(ytr[val], m.decision_function(Ltr[val]))
            print(f"  LR class_weight={cw}, C={C}: validation PR-AUC {ap:.4f}")
            if best is None or ap > best[0]:
                best = (ap, C, cw)
    _, C, cw = best
    lr_np = LogisticRegression(C=C, class_weight=cw, solver="liblinear", max_iter=300).fit(Ltr, ytr).decision_function(Lte)
    print(f"LR best: C={C}, class_weight={cw}")

    # ---- align with earlier predictions and flags
    flags = pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]]
    t = (test[["cve", "label", "cvss_score", "products"]]
         .assign(gb_np=gb_np, lr_np=lr_np)
         .merge(flags, on="cve")
         .merge(pd.read_parquet(PROC / "preds_gb.parquet"), on="cve")
         .merge(pd.read_parquet(PROC / "preds_tfidf_lr.parquet"), on="cve"))
    assert len(t) == len(test)
    pd.DataFrame({"cve": t["cve"], "score_gb_noprod": t["gb_np"], "score_lr_noprod": t["lr_np"]}).to_parquet(
        PROC / "preds_noprod.parquet", index=False)

    y = t["label"].to_numpy()
    early = t["early_kev"].fillna(False).to_numpy(dtype=bool)
    has_prod = (t["products"] != "").to_numpy()
    scores = {
        "EPSS": t["epss"].fillna(0).to_numpy(),
        "CVSS": t["cvss_score"].fillna(-1).to_numpy(),
        "GB with products": t["score_gb"].to_numpy(),
        "GB product-free": t["gb_np"].to_numpy(),
        "LR with products": t["score_tfidf_lr"].to_numpy(),
        "LR product-free": t["lr_np"].to_numpy(),
    }
    pairs = [("GB with products", "GB product-free"), ("LR with products", "LR product-free"),
             ("GB product-free", "LR product-free")]

    rows, diffs = [], []
    for sub_name, sub in (("all test CVEs", np.ones(len(y), bool)), ("has product data", has_prod)):
        for view, extra in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
            m = sub & extra
            yy = y[m]
            ss = {k: v[m] for k, v in scores.items()}
            b = boot(yy, ss)
            rows.append({"subset": sub_name, "view": view, "model": "Random", "positives": int(yy.sum()),
                         "PR-AUC": yy.mean()})
            for k, s in ss.items():
                r = evaluate(k, yy, s)
                lo, hi = np.percentile(b[k], [2.5, 97.5])
                rows.append({"subset": sub_name, "view": view, "model": k, "positives": int(yy.sum()),
                             "PR-AUC": r["PR-AUC"], "CI low": lo, "CI high": hi, "P@100": r["P@100"], "P@R": r["P@R"]})
            for a, c in pairs:
                d = b[a] - b[c]
                lo, hi = np.percentile(d, [2.5, 97.5])
                diffs.append({"subset": sub_name, "view": view, "difference": f"{a} - {c}",
                              "mean": d.mean(), "CI low": lo, "CI high": hi})
    table, paired = pd.DataFrame(rows), pd.DataFrame(diffs)
    print(f"\nTest CVEs with product data: {int(has_prod.sum())}, positives among them: {int(y[has_prod].sum())}")
    print("\n" + table.round(4).to_string(index=False))
    print("\n" + paired.round(4).to_string(index=False))

    out = (f"# Product-free sensitivity analysis\n\n"
           f"16,048 test CVEs have no product data and none of them is a positive. If NVD adds product data to "
           f"exploited CVEs earlier than to others, 'has product data' leaks the label. This analysis retrains "
           f"gradient boosting and TF-IDF+LR without any product or vendor features (same grid and 2023 validation "
           f"protocol; GB: see script output; LR: C={C}, class_weight={cw}) and evaluates on all test CVEs "
           f"and on the subset that has product data.\n\n"
           f"## Results (bootstrap 95% CIs, {N_BOOT} resamples)\n\n{to_md(table)}\n\n"
           f"PR-AUC values are not comparable across subsets because their base rates differ.\n\n"
           f"## Paired differences\n\n{to_md(paired)}\n")
    (DOCS / "product_free.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()