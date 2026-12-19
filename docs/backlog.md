# Backlog

- [x] Description-leakage check (done: docs/leakage_check.md; scrubbed text is the primary policy)
- [ ] Bootstrap confidence intervals for all PR-AUC and P@k numbers (only 134 fair-view positives)
- [ ] Discuss the scrubbing trade-off in docs/evaluation.md (removes legitimate vendor boilerplate)
- [ ] Check whether product-family memorization hurts on unseen products (group by vendor)
- [ ] Verify NVD attribution sentence word for word against NVD terms page
- [ ] Verify EPSS model-version dates on first.org and add them to data/README.md
- [ ] Move `evaluate()` out of `baselines.py` into a shared `evaluation.py`
- [ ] Pin or enforce the KEV catalog version in `build_dataset.py`
- [ ] Manifest completeness check (every raw file has a manifest entry)
- [ ] Sensitivity: evaluate only CVEs that have product data (16,048 test CVEs have none, 0 positives)
- [ ] Product-free ablation (text + CVSS + CWE only) for the "predicts at publication time" claim
- [ ] Verify NVD's KEV-prioritized enrichment against NVD's own statements before citing it
- [ ] Raise bootstrap resamples to 1000 for the paired differences
- [ ] Report the vendor-familiarity breakdown in docs/evaluation.md with the n=55 caveat