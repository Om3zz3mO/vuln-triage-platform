import datetime
import hashlib
import json
import warnings

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

import text_utils  # noqa: F401  (puts services/scorer on sys.path)
from common import ROOT
from features import cutoff_for_budget, score_records, texts_and_metas

warnings.filterwarnings("ignore", category=FutureWarning)

PROC = ROOT / "data" / "processed"
MODEL_DIR = ROOT / "models"
BUDGETS = (0.01, 0.02, 0.05, 0.1, 0.2)
C = 3


def records(df):
    return [(d, v, s, c.split("|") if c else [])
            for d, v, s, c in zip(df["description"].fillna(""), df["cvss_vector"], df["cvss_score"], df["cwes"])]


def main() -> None:
    df = pd.read_parquet(PROC / "dataset.parquet")
    train = df[df["split"] == "train"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)

    texts, metas = texts_and_metas(records(train))
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, max_features=200_000, sublinear_tf=True,
                         stop_words="english", dtype=np.float32)
    mv = TfidfVectorizer(token_pattern=r"\S+", min_df=3, sublinear_tf=True, dtype=np.float32)
    X = sp.hstack([tv.fit_transform(texts), mv.fit_transform(metas)]).tocsr()
    y = train["label"].to_numpy()
    model = LogisticRegression(C=C, solver="liblinear", max_iter=300, random_state=0).fit(X, y)
    print(f"trained on {len(train)} CVEs ({int(y.sum())} positives), {X.shape[1]} features")

    bundle = {"tv": tv, "mv": mv, "model": model}
    s_test = score_records(bundle, records(test))  # out-of-sample; labels are not used below
    bundle["ref_quantiles"] = np.quantile(s_test, np.linspace(0, 1, 1001)).tolist()
    bundle["cutoffs"] = {str(b): cutoff_for_budget(s_test, b) for b in BUDGETS}
    dataset_meta = json.loads((PROC / "dataset_meta.json").read_text(encoding="utf-8"))
    bundle["meta"] = {
        "version": "tfidf-lr-noprod-" + datetime.date.today().isoformat(),
        "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "sklearn_version": sklearn.__version__,
        "params": {"C": C, "class_weight": None, "solver": "liblinear"},
        "n_train": int(len(train)), "n_train_positives": int(y.sum()),
        "dataset": dataset_meta,
        "note": "Reference quantiles and cutoffs come from unlabeled test-set scores (2024-01 to 2025-06).",
    }

    MODEL_DIR.mkdir(exist_ok=True)
    path = MODEL_DIR / "scorer.joblib"
    joblib.dump(bundle, path, compress=3)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    (MODEL_DIR / "model_meta.json").write_text(
        json.dumps({"file": path.name, "sha256": sha, **bundle["meta"], "cutoffs": bundle["cutoffs"]}, indent=2),
        encoding="utf-8")
    print(f"saved {path} ({path.stat().st_size / 1e6:.1f} MB), sha256 {sha[:16]}...")
    print("cutoffs:", {k: round(v, 3) for k, v in bundle["cutoffs"].items()})

    pd.DataFrame({"cve": test["cve"], "score": s_test}).to_parquet(PROC / "preds_final_lr.parquet", index=False)
    old = pd.read_parquet(PROC / "preds_noprod.parquet")[["cve", "score_lr_noprod"]]
    cmp = pd.DataFrame({"cve": test["cve"], "new": s_test}).merge(old, on="cve")
    print(f"Spearman vs earlier product-free LR scores: {cmp['new'].corr(cmp['score_lr_noprod'], method='spearman'):.4f}")


if __name__ == "__main__":
    main()