import warnings

import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from baselines import evaluate
from common import ROOT
from text_utils import STRONG, scrub
from train_tfidf import meta_tokens, to_md

warnings.filterwarnings("ignore", category=FutureWarning)

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"

def fit_score(tr_text, te_text, tr_meta, te_meta, ytr, use_text, use_meta) -> np.ndarray:
    mtr, mte = [], []
    if use_text:
        tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, max_features=200_000,
                             sublinear_tf=True, stop_words="english", dtype=np.float32)
        mtr.append(tv.fit_transform(tr_text))
        mte.append(tv.transform(te_text))
    if use_meta:
        mv = TfidfVectorizer(token_pattern=r"\S+", min_df=3, sublinear_tf=True, dtype=np.float32)
        mtr.append(mv.fit_transform(tr_meta))
        mte.append(mv.transform(te_meta))
    model = LogisticRegression(C=3, solver="liblinear", max_iter=300)
    model.fit(sp.hstack(mtr).tocsr(), ytr)
    return model.decision_function(sp.hstack(mte).tocsr())


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    df["description"] = df["description"].fillna("")
    df["meta"] = [meta_tokens(r) for r in df.itertuples(index=False)]
    df["leak"] = df["description"].map(lambda s: bool(STRONG.search(s)))
    df["desc_clean"] = df["description"].map(scrub)

    flags = pd.read_parquet(PROC / "test_epss.parquet")[["cve", "early_kev"]]
    df = df.merge(flags, on="cve", how="left")

    prev = df.groupby(["split", "label"])["leak"].agg(n="size", pct_with_phrase="mean")
    prev["pct_with_phrase"] = (prev["pct_with_phrase"] * 100).round(2)
    print("Strong exploitation phrase in description:\n" + prev.to_string())
    tp = df[(df["split"] == "test") & (df["label"] == 1)]
    by_early = tp.groupby("early_kev")["leak"].agg(n="size", pct_with_phrase="mean")
    by_early["pct_with_phrase"] = (by_early["pct_with_phrase"] * 100).round(1)
    print("\nTest positives by early-KEV flag:\n" + by_early.to_string())

    train = df[df["split"] == "train"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)
    ytr, y = train["label"].to_numpy(), test["label"].to_numpy()
    early = test["early_kev"].fillna(False).to_numpy(dtype=bool)

    variants = [
        ("raw text + meta", "description", True, True),
        ("scrubbed text + meta", "desc_clean", True, True),
        ("scrubbed text only", "desc_clean", True, False),
        ("meta only", "description", False, True),
    ]
    rows = []
    for name, col, use_text, use_meta in variants:
        print(f"fitting: {name}")
        s = fit_score(train[col], test[col], train["meta"], test["meta"], ytr, use_text, use_meta)
        for view, mask in (("all", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
            r = evaluate(f"{name} [{view}]", y[mask], s[mask])
            rows.append({k: r[k] for k in ("model", "PR-AUC", "P@100", "P@R")})
    table = pd.DataFrame(rows)
    print("\n" + table.round(4).to_string(index=False))

    out = (f"# Leakage check (description phrases)\n\n"
           f"## Prevalence of strong exploitation phrases\n\n```\n{prev.to_string()}\n```\n\n"
           f"Test positives by early-KEV flag:\n\n```\n{by_early.to_string()}\n```\n\n"
           f"## Ablations (C=3, no class weights, scored on the test set)\n\n{to_md(table)}\n")
    (DOCS / "leakage_check.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()