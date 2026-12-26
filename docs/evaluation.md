# Evaluation

All results are on a time-split test set of 63,594 CVEs published 2024-01-01 to 2025-06-30, of which 282 (0.44%) are in CISA's KEV catalog. Accuracy is not reported because it is meaningless at this base rate. Data, labels and known leakage risks: [data/README.md](../data/README.md).

## Summary

- A TF-IDF + logistic regression model built from the scrubbed description, CVSS fields and CWE ids scores well above CVSS alone and below EPSS on both views. The gap to EPSS is clear on all positives and much less certain on the excluding-early-KEV view (134 positives).
- Transformers (four tested) did not beat it, at much higher cost. Gradient boosting with product features tied it; without them it was worse on all positives.
- At a 5% review budget the model catches about half of the exploited CVEs, with 4.5% precision. It is a prioritization aid, not a detector.
- Its blind spot is exploited CVEs with CVSS below 7: it caught 2 of 35.

## Two views of the test set

- **All positives (282).** EPSS here is inflated: 148 of the 282 positives were already in KEV on or before the EPSS snapshot used for them (median lag 16 days, maximum 72).
- **Excluding early-KEV (134 positives).** The fairer comparison for EPSS, but it also drops the fastest-exploited CVEs, which matter most operationally. Noisy: 134 positives.

## Results

PR-AUC with bootstrap 95% intervals. Intervals for the product-free model: [docs/product_free.md](product_free.md); others: [docs/model_comparison.md](model_comparison.md), [docs/transformer_comparison.md](transformer_comparison.md).

| Model | PR-AUC, all positives | PR-AUC, excl. early-KEV |
|---|---|---|
| Random | 0.0044 | 0.0021 |
| CVSS base score | 0.0122 | 0.0066 |
| EPSS (snapshot) | 0.277 (0.230–0.333) | 0.053 (0.024–0.099) |
| **TF-IDF + LR, product-free (served)** | **0.078 (0.057–0.110)** | **0.015 (0.012–0.023)** |
| TF-IDF + LR, with products | 0.080 (0.063–0.111) | 0.018 (0.013–0.028) |
| Gradient boosting, with products | 0.070 (0.056–0.098) | 0.023 (0.017–0.038) |
| Gradient boosting, product-free | 0.039 (0.027–0.062) | 0.015 (0.009–0.037) |
| Text-only transformers (4) | 0.031–0.044 | 0.010–0.015 |

What the paired comparisons support:

- EPSS beats every text-only transformer on both views (paired intervals exclude 0, though only just on the fair view).
- On the fair view, the differences among LR, gradient boosting and the transformers are within noise. No ranking among them is claimed.
- Dropping product metadata did not change LR (paired difference +0.003, interval includes 0) because descriptions already name vendors and products. It did lower gradient boosting on all positives (+0.032, interval excludes 0).

## Why not a transformer?

Same data, seed, epochs (3), learning rate, batch size and max length for all four. Input: scrubbed description only. Each epoch used all training positives and 20,000 sampled negatives (about 21,000 examples), not the full training set.

| Model | Params | Sec/epoch | Peak GPU | PR-AUC (all) |
|---|---:|---:|---:|---:|
| DistilBERT | 67M | 103 | 4.0 GB | 0.042 |
| RoBERTa | 125M | 201 | 6.8 GB | 0.044 |
| SecureBERT | 125M | 198 | 6.7 GB | 0.039 |
| DeBERTa-v3 | 184M | 358 | 13.0 GB | 0.031 |

Domain pretraining (SecureBERT versus RoBERTa) showed no benefit in this run. Settings were not tuned per model and each model was run once, so this says the transformers were not worth it at these settings, not that no transformer could be.

## Serving model and review budget

The served model is the product-free TF-IDF + LR. It can score a CVE at publication time, before NVD adds product data, and it is small and inspectable. Thresholds are score quantiles (a share of CVEs flagged), not values tuned on labels. Full table: [docs/threshold_sweep.md](threshold_sweep.md).

| Budget | Precision | Recall, all | Recall, excl. early-KEV | Miss rate among dismissed |
|---|---:|---:|---:|---:|
| 2% | 7.2% | 33% | 22% | 0.30% |
| 5% | 4.5% | 51% (45–57%) | 39% (31–47%) | 0.23% |
| 10% | 3.1% | 69% (64–74%) | 61% (53–69%) | 0.15% |
| 20% | 1.9% | 85% (80–88%) | 78% (71–84%) | 0.08% |

For comparison, the rule "CVSS ≥ 9" flags 12.9% of CVEs for 39% recall and 1.35% precision on all positives (not computed on the fair view).

The miss rate among dismissed CVEs is about 0.2%, so a random sample of 200 dismissed CVEs is expected to contain under one exploited CVE (in simulation it finds none 63% of the time). The audit loop therefore samples dismissed CVEs by stratum with equal allocation. In simulation this finds misses far more often (no miss in 21% of 200-item audits) but does not make the estimated rate precise: at 200 audits its spread is still larger than the rate itself. See [audit_design.md](audit_design.md).

## Failure analysis (5% budget)

Tables: [docs/failure_analysis.md](failure_analysis.md).

- **By severity.** Recall is 67% for CVSS ≥ 9, 50% for 7–8.9 and 6% (2 of 35) below 7.
- **By time.** Recall falls from 63% (2024Q1) to 40–47% (2025). Quarters have 35–60 positives each, so this suggests drift without establishing it.
- **Versus EPSS.** 77 of the 138 missed positives are in EPSS's own top 5%, but 54 of those are early-KEV (EPSS may have seen them). Of the 82 missed non-early positives, 23 are in EPSS's top 5%.

### Examples

Percentile is the rank among all test CVEs. "Not in KEV" refers to the catalog of 2026-12-19.

| CVE | Percentile | What happened |
|---|---:|---|
| CVE-2025-4123 | 12.0 | Missed. Grafana XSS with open redirect, CVSS 6.1, in KEV |
| CVE-2024-29745 | 22.3 | Missed. Local information disclosure, CVSS 5.5, in KEV |
| CVE-2025-24984 | 33.7 | Missed. Windows NTFS disclosure needing physical access, CVSS 4.6, in KEV |
| CVE-2025-21326 | 100 | False alarm. Internet Explorer RCE, terse title, not in KEV |
| CVE-2024-21334 | 100 | False alarm. OMI RCE, CVSS 9.8, not in KEV |
| CVE-2024-8638 | 100 | False alarm. Chrome V8 type confusion, not in KEV |

## Outside check against CISA's assessments

At a 5% budget, excluding KEV CVEs, the model flags 18.2% of CVEs that CISA rates automatable with total impact, against 4.8% of all assessed CVEs (EPSS: 16.2%). It flags only 3.1% of those with a proof of concept or active exploitation (EPSS: 9.3%). See [ssvc_comparison.md](ssvc_comparison.md).

## When not to trust the model

1. **Low-severity exploited CVEs.** XSS, information disclosure and local or physical-access issues rank low. Use independent signals.
2. **Terse vendor-style descriptions.** Short titles such as "Windows X Elevation of Privilege Vulnerability" and browser type-confusion entries reach the top percentile regardless of real-world exploitation. The model rewards vendor style as well as content.
3. **Vendors it hasn't seen.** The with-products LR placed 1 of 55 positives from unseen vendors in its top 1000. This was not measured for the served model.
4. **Later periods.** Performance may decline as the data moves away from the training period.
5. **Vendor statements of exploitation.** The model never sees them (scrubbed). triage-api escalates them by rule (`exploitation_reported`). CVEs in KEV are escalated as `known_exploited`, but only when `KEV_PATH` is set.
6. **Probabilities.** Scores are not calibrated. Percentiles are relative to the 2024–2025 test distribution, which may differ from a live scan stream.
7. **Findings without a CVSS vector.** In one probe, the same description moved from the 93rd to the 2nd percentile when the CVSS vector and score were removed. Training CVEs without a vector are mostly older ones (67% of train CVEs had one, against 100% of test CVEs), which likely teaches the model to read a missing vector as low risk. A finding without a vector should not be dismissed on the model's score alone.

## Limitations

- **Retrospective, not point-in-time.** Features come from NVD records downloaded in 2026 and may include later enrichment.
- **Model selection used the test set.** The choice among model families looked at test results, so the reported figures for the chosen model are somewhat optimistic.
- **Small fair-view sample.** 134 positives. Differences of a few thousandths of PR-AUC are noise.
- **Label.** KEV membership is a proxy for exploitation. Absence from KEV does not mean never exploited.
- **Single seed and one split** for all models.
- **Scrubbing is a regex.** Some exploitation language may remain. It also removes sentences that vendors wrote at patch time, which is legitimate signal.
- **False alarms not investigated.** Top-ranked negatives were not checked for exploitation outside KEV.
- **No intervals for precision@k.** Only PR-AUC has bootstrap intervals.
- **Product-free is not vendor-free.** Descriptions still name vendors.

## Reproduce

`task data`, `task data:build`, `task eval:baselines`, `task train:tfidf`, `task train:gb`, `task eval:robustness`, `task eval:productfree`, `task model:build`, `task eval:sweep`, `task eval:failures`. Transformer results come from `ml/notebooks/transformer_comparison.py` run on Kaggle, then `task eval:compare`.