# Vulnerability Triage & Compliance-Evidence Platform

![CI](https://github.com/Om3zz3mO/vuln-triage-platform/actions/workflows/ci.yml/badge.svg)

Go services ingest public vulnerability data, a small ML model predicts which CVEs get added to CISA's Known Exploited Vulnerabilities (KEV) list, humans audit what the model dismisses, and CI generates compliance evidence as code.

**Status: work in progress.** Data pipeline and baselines are done. Model training, the Go services, the CI evidence pipeline and the deployment manifests are still to come.

## Baseline results so far

Test set: 63,594 CVEs published 2024-01 to 2025-06, of which 282 (0.44%) are in KEV. Accuracy is not reported because it is meaningless at this base rate.

| Model | PR-AUC | Precision@100 |
|---|---:|---:|
| Random | 0.004 | n/a |
| CVSS base score | 0.012 | 0.07 |
| EPSS snapshot, all positives | 0.277 | 0.52 |
| EPSS snapshot, excluding early-KEV | 0.053 | 0.12 |

"Excluding early-KEV" drops the 148 positives that were already in KEV when the EPSS snapshot was taken. Without that adjustment EPSS looks much better than it is. Details and caveats: [docs/baselines.md](docs/baselines.md).

![Baseline PR curves](docs/baseline_pr_curve.png)

## Run it

Requires Go, Python 3.12 and [Task](https://taskfile.dev). Windows setup is the primary tested path.

```
task test             # Go and Python tests
task data             # download NVD, KEV and EPSS (set NVD_API_KEY first)
task data:build       # build the labeled dataset with the time split
task eval:baselines   # compute baselines and write docs/
```

## Documentation

- [Data sources, labels and leakage notes](data/README.md)
- [Baseline results](docs/baselines.md)

## Limitations

- NVD features come from records downloaded in 2026, so this is a retrospective temporal benchmark, not a strict point-in-time evaluation.
- EPSS is a comparison baseline only, never a model feature.
- Raw third-party data is not committed. The download scripts reproduce it.

## Data attribution

This product uses the NVD API but is not endorsed or certified by the NVD. Data also comes from CISA's KEV catalog and FIRST's EPSS. See [data/README.md](data/README.md) for terms.
- The NVD terms ask services that use the NVD API to display the notice "This product uses the NVD API but is not endorsed or certified by the NVD." prominently within the application. This documentation carries the notice. The reviewer CLI prints it when it starts, and triage-api serves it at `GET /about`.