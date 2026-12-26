# Backlog

Known gaps. Claims that depend on unverified items are caveated where they are made.

## Before relying on this for anything real

- [ ] triage-api authentication (a NetworkPolicy is the only access control)
- [ ] Verify the model SHA-256 before loading it
- [ ] Supply and refresh the KEV file in the Helm chart (it exceeds the ConfigMap size limit)
- [ ] Run a full audit round: at least 200 reviews with rubric draft 3 and a second reviewer on a sample

## Model and evaluation

- [ ] Vendor-unseen breakdown for the served model
- [ ] Text-only TF-IDF + LR with bootstrap intervals as the comparator for the transformers
- [ ] Intervals for precision@k; a paired comparison of the served model with EPSS
- [ ] Measure the missing-CVSS effect on the test set, then retrain with a missing-CVSS indicator
- [ ] Check top-ranked negatives for exploitation outside KEV
- [ ] Verify NVD's enrichment practice for KEV CVEs before drawing conclusions from missing product data
- [ ] Add EPSS to the threshold sweep; consider combining EPSS with the model
- [ ] Low-severity exploited CVEs: is a rule or a second model warranted?
- [ ] Repeat DistilBERT with several seeds and more epochs

## Services and data

- [ ] Re-score stored findings after scorer outages, policy changes and model changes
- [ ] Sample escalated findings for review so false positives are measured
- [ ] Persist the model version with each audit item
- [ ] Policy for findings without a CVE id
- [ ] CVSS base score from the vector for OSV findings
- [ ] Pin the KEV catalog version in build_dataset.py; manifest completeness check
- [ ] Scorer latency histogram counts failed calls as fast calls
- [ ] Parser tests modelled on the real Trivy report
- [ ] Trivy misconfiguration and secret results are not ingested
- [ ] Schedule the Traefik advisory fetch

## Platform

- [ ] Pin base images by digest, actions by commit SHA, and Checkov by version
- [ ] Update actions that still target Node.js 20
- [ ] Split scorer requirements into runtime and development lists
- [ ] Accepted-risk list for scan findings, with reasons and expiry dates
- [ ] Run the alert rules and dashboard against a live Prometheus and Grafana
- [ ] ml scripts depend on import order to set up sys.path

## Deliberately cut

- Kustomize: Helm covers the need.
- OSV download script: the ingestor reads OSV files, and nothing in the training data needs a download.
