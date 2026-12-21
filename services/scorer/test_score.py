import numpy as np
import pytest
import scipy.sparse as sp
from fastapi.testclient import TestClient
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

import app as app_module
from features import score_records, scrub, texts_and_metas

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
    bundle = {"tv": tv, "mv": mv, "model": model, "meta": {"version": "test"}}
    ref = score_records(bundle, recs)
    bundle["ref_quantiles"] = np.quantile(ref, np.linspace(0, 1, 1001)).tolist()
    bundle["cutoffs"] = {"0.05": float(np.median(ref))}
    return bundle


@pytest.fixture()
def client():
    app_module.STATE["bundle"] = make_bundle()
    app_module.STATE["budget"] = "0.05"
    yield TestClient(app_module.app)
    app_module.STATE["bundle"] = None


def body(desc, vec=None, score=None):
    return {"description": desc, "cvss_vector": vec, "cvss_score": score, "cwes": []}


def test_not_ready_without_model():
    app_module.STATE["bundle"] = None
    c = TestClient(app_module.app)
    assert c.get("/readyz").status_code == 503
    assert c.post("/score", json=body("anything")).status_code == 503


def test_ready_and_response_shape(client):
    assert client.get("/readyz").status_code == 200
    r = client.post("/score", json=body(RISKY, RISKY_VEC, 9.8))
    assert r.status_code == 200
    j = r.json()
    assert set(j) == {"score", "percentile", "flag", "budget", "model_version"}
    assert 0 <= j["percentile"] <= 100
    assert j["model_version"] == "test"


def test_risky_scores_above_benign_and_flags(client):
    risky = client.post("/score", json=body(RISKY, RISKY_VEC, 9.8)).json()
    benign = client.post("/score", json=body(BENIGN, BENIGN_VEC, 2.5)).json()
    assert risky["score"] > benign["score"]
    assert risky["percentile"] > benign["percentile"]
    assert risky["flag"] is True
    assert benign["flag"] is False


def test_missing_cvss_is_accepted(client):
    assert client.post("/score", json=body(RISKY)).status_code == 200


def test_exploitation_phrases_do_not_change_score(client):
    base = client.post("/score", json=body(RISKY, RISKY_VEC, 9.8)).json()["score"]
    leaky = RISKY + " The vendor is aware of reports that this issue is being exploited in the wild."
    assert client.post("/score", json=body(leaky, RISKY_VEC, 9.8)).json()["score"] == pytest.approx(base)


@pytest.mark.parametrize("payload", [
    {"description": ""},
    {"description": "x", "cvss_score": 11},
    {"description": "x", "cvss_score": -1},
    {"description": "x" * 20_001},
    {},
])
def test_invalid_input_rejected(client, payload):
    assert client.post("/score", json=payload).status_code == 422


def test_scrub_removes_only_leaky_sentences():
    out = scrub("A buffer overflow exists. Apple is aware of a report that this was actively exploited.")
    assert out == "A buffer overflow exists."

def test_nan_cvss_score_adds_no_score_token():
    from features import meta_tokens

    toks = meta_tokens(RISKY_VEC, float("nan"), []).split()
    assert "cvss_C_H" in toks
    assert not any(t.startswith("cvss_score_") for t in toks)