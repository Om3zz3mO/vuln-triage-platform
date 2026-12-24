# Backlog

Claims-critical items must be resolved, or explicitly caveated in the docs, before the repository is shared.

## Priority

- [x] Escalation override for known exploitation (KEV list and exploitation statements), and re-check of stored dismissals
- [ ] Verify the model SHA-256 before loading it
- [ ] Supply and refresh the KEV file in the Helm chart (it exceeds the ConfigMap size limit)

## Claims-critical

- [ ] Verify the NVD attribution sentence word for word against the NVD terms page (data/README.md, README.md)
- [ ] Verify the EPSS model-version dates on first.org and add them to data/README.md
- [ ] Verify the GitHub Advisory Database license and add attribution to docs/ingestor.md (believed CC-BY 4.0; not checked)
- [ ] Verify NVD's enrichment practice for KEV CVEs before citing it; if verified, revisit the missing-product shortcut analysis (16,048 test CVEs without product data have 0 positives)
- [ ] Bootstrap intervals for P@k (PR-AUC intervals exist) and 1000 resamples for the paired differences; only 134 fair-view positives
- [ ] docs/evaluation.md: add the scrubbing trade-off (it removes legitimate vendor boilerplate), that transformers saw about 21k samples per epoch rather than the full train set, and the vendor-familiarity breakdown for the serving model with its n=55 caveat
- [ ] Check whether the top false positives were exploited outside KEV (feeds the rubric)

## Model and evaluation

- [ ] Vendor-unseen breakdown for the serving model (preds_final_lr.parquet); does product-family memorization hurt on unseen vendors?
- [ ] Add scrubbed text-only TF-IDF + LR to compare_all.py with bootstrap intervals (the fair text-only comparator for the transformers)
- [ ] Quantify the missing-CVSS effect on the test set: blank the CVSS fields for positives, rescore with the serving model, compare percentiles and recall at the 5% budget; repeat the sensitivity probe on more texts
- [ ] Retrain with a missing-CVSS indicator (or without CVSS features) and compare with the escalation policy
- [ ] Add an EPSS row to the threshold sweep for context
- [ ] Combine EPSS and the model (23 non-early missed positives are in EPSS's top 5%); EPSS stays out of the training features
- [ ] Low-severity exploited CVEs (CVSS < 7: 2 of 35 caught): is a rule or a second model warranted?
- [ ] Transformers: repeat DistilBERT with 3 seeds and more epochs before concluding anything; run one model per T4 in parallel next time
- [ ] Choose and document the default review budget as a capacity decision (5% gives 51% recall, 10% gives 69%)
- [ ] Move evaluate() out of baselines.py into a shared evaluation.py
- [ ] Kustomize: deliberately cut, Helm covers the need

## Data pipeline

- [ ] Pin or enforce the KEV catalog version in build_dataset.py
- [ ] Manifest completeness check (every raw file has a manifest entry)
- [ ] Compute the CVSS base score from the vector for OSV findings

## Audit

- [ ] Second pilot of rubric draft 2 (the first pilot database was deleted; re-ingest the Traefik advisories and the synthetic Trivy findings)
- [ ] Second-reviewer overlap sample and an agreement statistic
- [ ] Replace the simulation's audit interval with an informative one (exact or resampling-based)
- [ ] Re-estimate stratum shares and sampling probabilities after the first real audit round (the simulation was tuned on test labels, so it is optimistic)
- [ ] Sample escalated findings for review so false positives, including no_cvss escalations, are measured (FP counter)
- [ ] Persist the model version with each audit item and handle stratum boundaries after a model change

## Services

- [ ] triage-api authentication (or a NetworkPolicy) before it is exposed beyond a cluster
- [ ] Re-score / re-decide job for stored findings: scorer_unavailable escalations, policy changes, model changes
- [ ] Scorer latency histogram: observe successful calls only, or label by outcome (failed calls currently look like fast requests)
- [ ] Policy for findings without a CVE id (about a third of the repository's Traefik advisories; currently skipped and counted): ingest them under their GHSA id?
- [ ] Explain the 63 to 70 kept difference in the Traefik fetch (repository copies may carry CVE ids the global copies lack)
- [ ] Ingest Trivy misconfiguration and secret results, or document that they are out of scope
- [ ] Replace the synthetic Trivy fixture with a real report generated in CI
- [ ] Traefik fetch scheduling: CI or a Kubernetes CronJob

## Platform

- [ ] Pin base images by digest and GitHub Actions by commit SHA
- [ ] Split services/scorer/requirements.txt into runtime and dev lists so the image has no test libraries
- [ ] Stand-in scorer model for CI (shared with test_score.py) so the kind smoke test can reach /readyz 200
- [ ] Decide whether the reviewer image is useful (it is an interactive CLI) or only the ingestor image is needed
- [ ] Prometheus rules: a sustained rate of scorer_unavailable escalations; an unusually high no_cvss share
- [ ] Read the first lint and scan reports, fix the real findings, then set ENFORCE to "true" (decision 004); record accepted risks with a reason and an expiry date
- [ ] Pin checkov (golangci-lint v2.16.0 and ruff 0.17.8 are pinned)
- [ ] ml scripts depend on import order for sys.path setup (text_utils); move the path setup into common.py
- [ ] Scorer image: 211 Debian and 12 Python findings; compare a smaller base or fewer packages, and bump any Python pins that have a fixed version
- [ ] Add ingestor parser tests modelled on the real report (repeated CVEs across packages, TEMP-* ids)
- [ ] Accepted-risk ignore file for scans (reason and expiry date per entry) when the first accepted finding appears
- [ ] Record the severity breakdown of the no_cvss escalations in decision 002

## Done

- [x] Description-leakage check (docs/leakage_check.md); scrubbed text is the primary policy
- [x] Product-free ablation and the has-product-data subset (docs/product_free.md)
- [x] Vendor-unseen breakdown for the with-products models (docs/robustness.md)
- [x] Stratified audit sampling: simulation (docs/audit_simulation.md) and implementation in triage-api
- [x] Traefik advisories fetcher, reconciled against the repository endpoint (docs/ingestor.md)
- [x] No-CVSS policy (docs/decisions/002-missing-cvss.md)
- [x] Scorer image includes features.py and loads the model from SCORER_MODEL_PATH
- [x] Investigation of why 0 of 70 Traefik advisories were flagged (docs/audit_pilot_1.md); the KEV check of the v3-only advisories was not run
- [x] Audit rate versus KEV-based rate documented as different quantities (docs/audit_design.md)
- [x] "Product-free is not vendor-free" stated in docs/evaluation.md
- [x] Verified the NVD attribution sentence against the Terms of Use page (2026-12-21); README.md and data/README.md 
- [x] Display the NVD notice inside the application (reviewer banner; triage-api GET /about)
- [x] Parse a real Trivy JSON report with the ingestor (2026-12-22, scorer image: 223 records, 104 kept, 15 without a CVE id; triage-api image: 0 records)