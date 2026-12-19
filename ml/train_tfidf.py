from text_utils import scrub
import matplotlib
import numpy as np
import warnings
import pandas as pd
import scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve

from baselines import evaluate
from common import ROOT

warnings.filterwarnings("ignore", category=FutureWarning)

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
VAL_START = pd.Timestamp("2023-01-01", tz="UTC")
KEYMAP = {"VC": "C", "VI": "I", "VA": "A"}  # map CVSS v4 names onto v3 names


def meta_tokens(row) -> str:
    toks = []
    v = row.cvss_vector
    if isinstance(v, str):
        for part in v.split("/")[1:]:
            k, _, val = part.partition(":")
            toks.append(f"cvss_{KEYMAP.get(k, k)}_{val}")
        toks.append(f"cvss_score_{int(row.cvss_score)}")
    else:
        toks.append("cvss_missing")
    toks += [f"cwe_{c}" for c in row.cwes.split("|") if c]
    for p in row.products.split("|"):
        if p:
            toks += [f"prod_{p}", f"vendor_{p.split(':')[0]}"]
    return " ".join(toks)


def to_md(table: pd.DataFrame) -> str:
    cols = list(table.columns)
    md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in table.iterrows():
        md.append("| " + " | ".join(
            r[c] if isinstance(r[c], str) else (f"{r[c]:.4f}" if pd.notna(r[c]) else "") for c in cols) + " |")
    return "\n".join(md)


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    df["description"] = df["description"].fillna("")
    df["description"] = df["description"].map(scrub)
    df["meta"] = [meta_tokens(r) for r in df.itertuples(index=False)]
    train = df[df["split"] == "train"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)

    flags = pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss", "early_kev"]]
    test = test.merge(flags, on="cve", how="left")
    assert len(test) == (df["split"] == "test").sum()

    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, max_features=200_000,
                         sublinear_tf=True, stop_words="english", dtype=np.float32)
    mv = TfidfVectorizer(token_pattern=r"\S+", min_df=3, sublinear_tf=True, dtype=np.float32)
    Xtr = sp.hstack([tv.fit_transform(train["description"]), mv.fit_transform(train["meta"])]).tocsr()
    Xte = sp.hstack([tv.transform(test["description"]), mv.transform(test["meta"])]).tocsr()
    names = np.array(list(tv.get_feature_names_out()) + ["[meta] " + n for n in mv.get_feature_names_out()])
    print(f"Features: {Xtr.shape[1]}  train rows: {Xtr.shape[0]}  test rows: {Xte.shape[0]}")

    ytr = train["label"].to_numpy()
    fit = (train["published"] < VAL_START).to_numpy()
    val = ~fit
    print(f"Validation: fit on {fit.sum()} CVEs ({ytr[fit].sum()} pos), validate on {val.sum()} ({ytr[val].sum()} pos)")

    best = None
    for cw in ("balanced", None):
        for C in (0.3, 1, 3):
            m = LogisticRegression(C=C, class_weight=cw, solver="liblinear", max_iter=300)
            m.fit(Xtr[fit], ytr[fit])
            ap = average_precision_score(ytr[val], m.decision_function(Xtr[val]))
            print(f"  class_weight={cw}, C={C}: validation PR-AUC {ap:.4f}")
            if best is None or ap > best[0]:
                best = (ap, C, cw)
    _, C, cw = best
    print(f"Best: C={C}, class_weight={cw}")

    model = LogisticRegression(C=C, class_weight=cw, solver="liblinear", max_iter=300).fit(Xtr, ytr)
    score = model.decision_function(Xte)

    coef = model.coef_[0]
    print("\nTop 30 features pushing toward KEV (sanity check):")
    for i in np.argsort(-coef)[:30]:
        print(f"  {coef[i]:+.2f}  {names[i]}")

    y = test["label"].to_numpy()
    early = test["early_kev"].fillna(False).to_numpy(dtype=bool)
    keep = ~early
    cvss = test["cvss_score"].fillna(-1).to_numpy()
    epss = test["epss"].fillna(0).to_numpy()
    scores = {"CVSS": cvss, "EPSS": epss, "TF-IDF+LR": score}

    rows = []
    for view, mask in (("all positives", np.ones(len(y), bool)), ("excl. early-KEV", keep)):
        rows.append(evaluate(f"Random ({view})", y[mask], None))
        for name, s in scores.items():
            rows.append(evaluate(f"{name} ({view})", y[mask], s[mask]))
    table = pd.DataFrame(rows)
    print("\n" + table.round(4).to_string(index=False))

    # does the model catch the fast-exploited CVEs? (top 1000 of all test CVEs)
    top = np.zeros(len(y), bool)
    top[np.argsort(-score)[:1000]] = True
    r_early = (top & early & (y == 1)).sum() / max((early & (y == 1)).sum(), 1)
    r_late = (top & ~early & (y == 1)).sum() / max((~early & (y == 1)).sum(), 1)
    rec = (f"Recall within the model's top 1000 test CVEs: early-KEV positives {r_early:.1%}, "
           f"other positives {r_late:.1%}")
    print("\n" + rec)

    pd.DataFrame({"cve": test["cve"], "score_tfidf_lr": score}).to_parquet(
        PROC / "preds_tfidf_lr.parquet", index=False)

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    for ax, (title, mask) in zip(axes, (("All positives", np.ones(len(y), bool)), ("Excluding early-KEV", keep))):
        for name, s in scores.items():
            p, r, _ = precision_recall_curve(y[mask], s[mask])
            ax.plot(r, p, label=f"{name} (AP={average_precision_score(y[mask], s[mask]):.3f})")
        ax.axhline(y[mask].mean(), color="gray", linestyle=":", label="Random")
        ax.set_title(title)
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision")
        ax.set_ylim(0, 1.02)
        ax.legend()
    fig.tight_layout()
    fig.savefig(DOCS / "model_pr_curve.png", dpi=150)

    note = (f"\nDescriptions are scrubbed of sentences containing strong exploitation phrases "
            f"(see leakage_check.md). Chosen on 2023 validation: C={C}, class_weight={cw}. {rec}. "
            f"'excl. early-KEV' drops positives already in KEV on or before their EPSS snapshot. "
            f"P@R = precision at k = number of positives.\n")
    (DOCS / "model_results.md").write_text("# Model results\n\n" + to_md(table) + "\n" + note,
                                           encoding="utf-8")


if __name__ == "__main__":
    main()