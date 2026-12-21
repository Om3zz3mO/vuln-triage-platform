import math
import re

import numpy as np
import scipy.sparse as sp

STRONG = re.compile(
    r"in the wild|actively exploit\w*|being exploited|known to be exploited|"
    r"aware of (?:a |the )?reports?|reports? of (?:active )?exploitation|"
    r"under (?:active )?exploitation|may have been (?:actively )?exploited|"
    r"exploitation (?:of this|has been|is occurring)",
    re.IGNORECASE,
)
KEYMAP = {"VC": "C", "VI": "I", "VA": "A"}  # CVSS v4 names -> v3 names


def scrub(text: str) -> str:
    """Drop sentences that contain strong exploitation-in-the-wild language."""
    sentences = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(s for s in sentences if not STRONG.search(s))


def meta_tokens(cvss_vector, cvss_score, cwes) -> str:
    """Product-free metadata tokens: CVSS vector parts, CVSS score, CWE ids."""
    toks = []
    if isinstance(cvss_vector, str) and cvss_vector:
        for part in cvss_vector.split("/")[1:]:
            k, _, val = part.partition(":")
            toks.append(f"cvss_{KEYMAP.get(k, k)}_{val}")
        if cvss_score is not None and not math.isnan(cvss_score):  # not None, not NaN
            toks.append(f"cvss_score_{int(cvss_score)}")
    else:
        toks.append("cvss_missing")
    toks += [f"cwe_{c}" for c in cwes if c]
    return " ".join(toks)


def texts_and_metas(records):
    """records: iterable of (description, cvss_vector, cvss_score, cwes)."""
    texts = [scrub(d or "") for d, *_ in records]
    metas = [meta_tokens(v, s, c) for _, v, s, c in records]
    return texts, metas


def score_records(bundle, records) -> np.ndarray:
    texts, metas = texts_and_metas(records)
    X = sp.hstack([bundle["tv"].transform(texts), bundle["mv"].transform(metas)]).tocsr()
    return bundle["model"].decision_function(X)


def cutoff_for_budget(scores, budget: float) -> float:
    """Score cutoff that flags the top `budget` share of the given scores."""
    n = max(1, round(budget * len(scores)))
    return float(np.sort(scores)[::-1][n - 1])