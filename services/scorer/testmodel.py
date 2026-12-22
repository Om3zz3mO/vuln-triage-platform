"""Tiny synthetic model for tests and the CI cluster. It is not the real model."""
import sys

import joblib
import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from features import score_records, texts_and_metas

RISKY = "Unauthenticated remote code execution in appliance gateway allows arbitrary commands."
BENIGN = "Cosmetic display issue in desktop viewer plugin causes minor crash with crafted local file."
RISKY_VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
BENIGN_VEC = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"


def make_bundle():
    recs = ([(f"Unauthenticated remote code execution in appliance gateway version {i} allows arbitrary commands.",
              RISKY_VEC, 9.8, []) for i in range(30)]
            + [(f"Cosmetic display issue in desktop viewer plugin {i} causes minor crash with crafted local file.",
                BENIGN_VEC, 2.5, []) for i in range(30)])
    y = np.array([1] * 30 + [0] * 30)
    texts, metas = texts_and_metas(recs)
    tv = TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)
    mv = TfidfVectorizer(token_pattern=r"\S+", min_df=1, sublinear_tf=True)
    X = sp.hstack([tv.fit_transform(texts), mv.fit_transform(metas)]).tocsr()
    model = LogisticRegression(C=3, solver="liblinear", random_state=0).fit(X, y)
    bundle = {"tv": tv, "mv": mv, "model": model, "meta": {"version": "stand-in"}}
    ref = score_records(bundle, recs)
    bundle["ref_quantiles"] = np.quantile(ref, np.linspace(0, 1, 1001)).tolist()
    bundle["cutoffs"] = {"0.05": float(np.median(ref))}
    return bundle


if __name__ == "__main__":
    joblib.dump(make_bundle(), sys.argv[1])