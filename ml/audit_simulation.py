import numpy as np
import pandas as pd

import text_utils  # noqa: F401
from common import ROOT
from features import cutoff_for_budget
from train_tfidf import to_md

PROC = ROOT / "data" / "processed"
DOCS = ROOT / "docs"
BUDGET = 0.05
STRATA = (0.03, 0.07, 0.20, 0.70)  # shares of dismissed items, nearest the cutoff first
SCHEMES = {
    "proportional (= random)": STRATA,
    "equal": (0.25, 0.25, 0.25, 0.25),
    "near-cutoff heavy": (0.40, 0.30, 0.20, 0.10),
}
NS = (200, 400, 800)
REPS = 4000


def main() -> None:
    ds = pd.read_parquet(PROC / "dataset.parquet", columns=["cve", "split", "label"])
    test = ds[ds["split"] == "test"][["cve", "label"]]
    t = test.merge(pd.read_parquet(PROC / "preds_final_lr.parquet"), on="cve")
    assert len(t) == len(test)
    cutoff = cutoff_for_budget(t["score"].to_numpy(), BUDGET)
    dis = t[t["score"] < cutoff].sort_values("score", ascending=False).reset_index(drop=True)
    N = len(dis)
    edges = np.concatenate([[0], np.round(np.cumsum(STRATA) * N).astype(int)])
    strata = [dis["label"].to_numpy()[edges[i]:edges[i + 1]] for i in range(len(STRATA))]
    N_h = np.array([len(s) for s in strata])
    K_h = np.array([int(s.sum()) for s in strata])
    W = N_h / N
    true = K_h.sum() / N
    print(f"Dismissed at {BUDGET:.0%} budget: {N}, positives among them: {K_h.sum()} ({100 * true:.3f}%)")

    st = pd.DataFrame({"stratum": ["1 (nearest cutoff)", "2", "3", "4 (lowest scores)"],
                       "share of dismissed": STRATA, "CVEs": N_h, "positives": K_h,
                       "miss rate %": 100 * K_h / N_h, "share of all misses %": 100 * K_h / K_h.sum()})
    print("\n" + st.round(3).to_string(index=False))
    print(f"\nSimple random sampling needs about {int(10 / true):,} audits to expect 10 positives.")

    rng = np.random.default_rng(0)
    rows = []
    for scheme, shares in SCHEMES.items():
        for n in NS:
            n_h = np.minimum(np.maximum(1, np.round(np.array(shares) * n)).astype(int), N_h)
            x = rng.hypergeometric(K_h, N_h - K_h, n_h, size=(REPS, len(STRATA)))
            est = (W * x / n_h).sum(1)
            pt = (x + 0.5) / (n_h + 1)
            sd = np.sqrt((W ** 2 * pt * (1 - pt) / n_h * (1 - n_h / N_h)).sum(1))
            lo, hi = np.clip(est - 1.96 * sd, 0, None), est + 1.96 * sd
            rows.append({"scheme": scheme, "audits": int(n_h.sum()),
                         "mean estimate %": 100 * est.mean(), "true %": 100 * true,
                         "spread (SD) %": 100 * est.std(), "relative spread": est.std() / true,
                         "audits finding 0 misses": (x.sum(1) == 0).mean(),
                         "interval covers truth": ((lo <= true) & (true <= hi)).mean(),
                         "median interval width %": 100 * np.median(hi - lo)})
    res = pd.DataFrame(rows)
    print("\n" + res.round(3).to_string(index=False))

    out = ("# Audit sampling simulation\n\n"
           f"Dismissed CVEs at the {BUDGET:.0%} review budget on the test set: {N:,}, of which {K_h.sum()} are KEV "
           f"positives ({100 * true:.2f}%). Strata are shares of the dismissed items by score, nearest the cutoff "
           f"first. Each row is {REPS} simulated audits drawn without replacement from the real labels. The "
           "interval is an approximate stratified normal interval and is unreliable at small counts, which "
           "the coverage column shows.\n\n"
           f"## Where the misses are\n\n{to_md(st)}\n\n## Simulated audits\n\n{to_md(res)}\n")
    (DOCS / "audit_simulation.md").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()