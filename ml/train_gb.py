import re
import warnings
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score

from baselines import evaluate
from common import ROOT
from text_utils import scrub
from train_tfidf import to_md

warnings.filterwarnings("ignore", category=FutureWarning)

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
VAL_START = pd.Timestamp("2023-01-01", tz="UTC")
CAT_KEYS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
RENAME = {"VC": "C", "VI": "I", "VA": "A"}  # CVSS v4 names -> v3 names
VERSIONS = {"3.0": 0, "3.1": 1, "4.0": 2}
KEYWORDS = {
    "remote": r"\bremote", "unauth": r"unauthenticated|without authentication",
    "rce": r"arbitrary (?:code|command)|code execution|remote code",
    "privesc": r"privilege", "deser": r"deserializ", "overflow": r"buffer overflow|out-of-bounds",
    "sqli": r"sql injection", "cmdi": r"command injection|os command",
    "authbypass": r"authentication bypass|bypass authentication",
    "traversal": r"path traversal|directory traversal", "uaf": r"use[- ]after[- ]free",
    "typeconf": r"type confusion", "xss": r"cross-site scripting",
}
GRID = [
    {"learning_rate": 0.05, "max_leaf_nodes": 15, "class_weight": None},
    {"learning_rate": 0.05, "max_leaf_nodes": 31, "class_weight": None},
    {"learning_rate": 0.05, "max_leaf_nodes": 15, "class_weight": "balanced"},
    {"learning_rate": 0.03, "max_leaf_nodes": 7, "class_weight": None},
]


def parse_vec(v) -> dict:
    d = {}
    if isinstance(v, str):
        for part in v.split("/")[1:]:
            k, _, val = part.partition(":")
            d[RENAME.get(k, k)] = val
    return d


def build(df, cats, cwe_top, vend_top):
    cols = {"cvss_score": df["cvss_score"].astype(float).to_numpy()}
    cols["cvss_version"] = df["cvss_version"].map(VERSIONS).astype(float).to_numpy()
    vecs = [parse_vec(v) for v in df["cvss_vector"]]
    for k in CAT_KEYS:
        lut = {v: i for i, v in enumerate(cats[k])}
        cols[f"cvss_{k}"] = np.array([lut.get(d.get(k), np.nan) for d in vecs], dtype=float)
    cat_cols = ["cvss_version"] + [f"cvss_{k}" for k in CAT_KEYS]

    cwes = df["cwes"].map(lambda s: set(s.split("|")) if s else set())
    vends = df["products"].map(lambda s: {p.split(":")[0] for p in s.split("|") if p})
    cols["n_cwes"] = cwes.map(len).to_numpy(float)
    cols["n_vendors"] = vends.map(len).to_numpy(float)
    cols["n_products"] = df["products"].map(lambda s: len(s.split("|")) if s else 0).to_numpy(float)
    cols["desc_words"] = df["desc"].map(lambda s: len(s.split())).to_numpy(float)
    for c in cwe_top:
        cols[f"cwe_{c}"] = cwes.map(lambda s, c=c: c in s).to_numpy(float)
    for v in vend_top:
        cols[f"vendor_{v}"] = vends.map(lambda s, v=v: v in s).to_numpy(float)
    for name, pat in KEYWORDS.items():
        rx = re.compile(pat)
        cols[f"kw_{name}"] = df["desc"].map(lambda s, rx=rx: bool(rx.search(s))).to_numpy(float)

    names = list(cols)
    X = np.column_stack([cols[n] for n in names]).astype(np.float32)
    return X, names, np.array([n in cat_cols for n in names])


def boot_ci(y, s, idx):
    aps = np.array([average_precision_score(y[i], s[i]) for i in idx])
    return np.percentile(aps, [2.5, 97.5])


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    df["desc"] = df["description"].fillna("").map(scrub).str.lower()
    cats = {k: sorted({d[k] for d in map(parse_vec, df["cvss_vector"]) if k in d}) for k in CAT_KEYS}
    train = df[df["split"] == "train"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)

    cwe_top = [c for c, _ in Counter(c for s in train["cwes"] for c in set(s.split("|")) if c).most_common(60)]
    vend_top = [v for v, _ in Counter(
        v for s in train["products"] for v in {p.split(":")[0] for p in s.split("|") if p}).most_common(200)]
    Xtr, names, cat_mask = build(train, cats, cwe_top, vend_top)
    Xte, _, _ = build(test, cats, cwe_top, vend_top)
    print(f"Features: {len(names)}  train: {Xtr.shape}  test: {Xte.shape}")

    ytr = train["label"].to_numpy()
    fit = (train["published"] < VAL_START).to_numpy()
    val = ~fit
    print(f"Validation: fit on {fit.sum()} ({ytr[fit].sum()} pos), validate on {val.sum()} ({ytr[val].sum()} pos)")

    def make(cfg):
        return HistGradientBoostingClassifier(max_iter=300, min_samples_leaf=50, l2_regularization=1.0,
                                              categorical_features=cat_mask, early_stopping=False,
                                              random_state=0, **cfg)

    best = None
    for cfg in GRID:
        m = make(cfg).fit(Xtr[fit], ytr[fit])
        ap = average_precision_score(ytr[val], m.predict_proba(Xtr[val])[:, 1])
        print(f"  {cfg}: validation PR-AUC {ap:.4f}")
        if best is None or ap > best[0]:
            best = (ap, cfg)
    print(f"Best: {best[1]}")
    score_gb = make(best[1]).fit(Xtr, ytr).predict_proba(Xte)[:, 1]

    # align everything on cve
    lr = pd.read_parquet(PROC / "preds_tfidf_lr.parquet")
    fl = pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]]
    t = test[["cve", "label", "cvss_score"]].assign(score_gb=score_gb).merge(lr, on="cve").merge(fl, on="cve")
    assert len(t) == len(test)
    pd.DataFrame({"cve": t["cve"], "score_gb": t["score_gb"]}).to_parquet(PROC / "preds_gb.parquet", index=False)

    y = t["label"].to_numpy()
    early = t["early_kev"].fillna(False).to_numpy(dtype=bool)
    scores = {"CVSS": t["cvss_score"].fillna(-1).to_numpy(), "EPSS": t["epss"].fillna(0).to_numpy(),
              "TF-IDF+LR": t["score_tfidf_lr"].to_numpy(), "Grad. boosting": t["score_gb"].to_numpy()}

    rng = np.random.default_rng(0)
    rows = []
    for view, mask in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", ~early)):
        yy = y[mask]
        idx = [rng.integers(0, len(yy), len(yy)) for _ in range(200)]
        rows.append({"model": f"Random ({view})", "PR-AUC": yy.mean()})
        for name, s in scores.items():
            ss = s[mask]
            r = evaluate(name, yy, ss)
            lo, hi = boot_ci(yy, ss, idx)
            rows.append({"model": f"{name} ({view})", "PR-AUC": r["PR-AUC"], "CI low": lo, "CI high": hi,
                         "P@100": r["P@100"], "P@R": r["P@R"]})
    table = pd.DataFrame(rows)
    print("\n" + table.round(4).to_string(index=False))

    note = (f"\nBootstrap 95% intervals: 200 resamples of test CVEs (seed 0). Gradient boosting chosen on 2023 "
            f"validation from a 4-config grid ({best[1]}); validation had only {int(ytr[val].sum())} positives, "
            f"so the choice is weakly supported. Descriptions are scrubbed of strong exploitation phrases. "
            f"Models were not tuned on the test set. P@R = precision at k = number of positives.\n")
    (DOCS / "model_comparison.md").write_text("# Model comparison\n\n" + to_md(table) + "\n" + note, encoding="utf-8")


if __name__ == "__main__":
    main()