# Vulnerability Triage & Compliance-Evidence Platform

![CI](https://github.com/Om3zz3mO/vuln-triage-platform/actions/workflows/ci.yml/badge.svg)
![Evidence](https://github.com/Om3zz3mO/vuln-triage-platform/actions/workflows/evidence.yml/badge.svg)

Scanners report more vulnerabilities than a team can read, and very few are ever exploited. This project ranks findings with a small model, overrides the model when exploitation is already known, lets people audit what it dismisses, and builds an evidence report from CI results. It is a portfolio project, not a production system.

```mermaid
flowchart LR
  src[Trivy, OSV, GitHub advisories] --> ing[ingestor]
  ing --> api[triage-api]
  api <--> sc[scorer]
  kev[KEV list] --> api
  api --> db[(SQLite)]
  rev[reviewer CLI] <--> api
  api --> met[metrics and alerts]
```

## Demo

Real output from a local run on synthetic findings, trimmed.

```text
> go run ./services/ingestor trivy -file services/ingestor/testdata/trivy_synthetic.json
Parsed 4 record(s): kept 3 (0 duplicate(s) within the input); skipped 1 without a CVE id, 0 without a description, 0 withdrawn.
Sent 3 of 3: created 3 (escalated 1, dismissed 2), already known 0, rejected 0, failed 0, unsent 0.

> go run ./services/reviewer review -reviewer you
---- [1/2] CVE-2099-0002 ----
CVSS: 2.5 (CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N)
A cosmetic display issue in a desktop viewer plugin causes a minor crash with a crafted local file.
Should this dismissed finding have been escalated? o
Recorded: ok
[second item trimmed]

> go run ./services/reviewer summary
Dismissed findings: 2. Reviewed: 2. Misses (should have been escalated): 0. Unclear: 0.
Warning: 2 reviews is below the design minimum of 200 (docs/audit_design.md).
```

## Results

Trained on CVEs published before 2024 and tested on 63,594 published 2024-01 to 2025-06, of which 282 (0.44%) are in CISA's KEV catalog. Accuracy is meaningless at this base rate.

| PR-AUC | All positives | Excluding early-KEV |
|---|---:|---:|
| Random | 0.004 | 0.002 |
| CVSS base score | 0.012 | 0.007 |
| **Served model (TF-IDF + logistic regression)** | **0.078** | **0.015** |
| EPSS snapshot | 0.277 | 0.053 |

- **EPSS scores higher than this model on both views.** The gap is clear on all positives and much less certain excluding early-KEV. The model beats CVSS and does not beat EPSS.
- At a 5% review budget it catches 51% of exploited CVEs (39% excluding early-KEV), with 4.5% precision.
- Four transformers were tested and were not worth their cost.

"Early-KEV" means already in KEV when the EPSS score was taken. Details: [docs/evaluation.md](docs/evaluation.md).

## What it cannot do

- It caught 2 of 35 exploited CVEs with CVSS below 7.
- It flags CVEs that CISA marks as having a proof of concept or active exploitation (KEV excluded) less often than CVEs overall: 3.1% against 4.8%.
- It scores findings without a CVSS vector very low, so they are escalated instead.
- No audit miss rate has been established. The two pilots were small, non-random, single-reviewer and not blind.
- The API has no authentication.
- The Helm chart does not yet supply the KEV list.
- Features come from NVD records as downloaded in 2026, not as they were at publication.

## Engineering

- Go services with table-driven tests; the scorer is Python and FastAPI.
- CI: lint, tests, Trivy, Checkov, Hadolint, SBOMs, a kind cluster test with NetworkPolicy checks, and an [evidence report](controls/mapping.yaml). `main` requires a pull request and passing checks.
- Deployment: hardened Helm chart behind Traefik. The Argo CD layout is schema-checked and never synced.
- Terraform for AWS and GCP: [validated, not applied](deploy/terraform/README.md).

## Try it (Windows PowerShell)

Needs Go and Python 3.12. This uses a tiny **stand-in model**, so it needs no data download. Its scores mean nothing.

```powershell
cd services\scorer
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force ..\..\models | Out-Null
.\.venv\Scripts\python testmodel.py ..\..\models\standin.joblib
$env:SCORER_MODEL_PATH = "..\..\models\standin.joblib"
.\.venv\Scripts\python -m uvicorn app:app --port 8000
```

In a second terminal, from the repo root:

```powershell
$env:AUDIT_PROBS = "1,1,1,1"
go run ./services/triage-api
```

In a third:

```powershell
go run ./services/ingestor trivy -file services/ingestor/testdata/trivy_synthetic.json
go run ./services/reviewer review -reviewer you
go run ./services/reviewer summary
```

To build the real model: `task data`, `task data:build`, `task model:build`.

## Documentation

[Data and provenance](data/README.md) · [Evaluation](docs/evaluation.md) · [CISA comparison](docs/ssvc_comparison.md) · [Audit design](docs/audit_design.md) · [Threat model](docs/threat-model.md) · [Simulated post-mortem](docs/postmortem-001.md) · [Decisions](docs/decisions) · [SLO](observability/slo.md) · [Sample evidence report](docs/samples/evidence-report.md) · [Sample questionnaire](docs/samples/questionnaire-draft.md) · [Sample evidence report](docs/samples/evidence-report.md) · [Sample questionnaire draft](docs/samples/questionnaire-draft.md) · [Backlog](docs/backlog.md)

## Attribution

This product uses the NVD API but is not endorsed or certified by the NVD. Exploitation labels come from CISA's KEV catalog and comparison scores from FIRST's EPSS. None of them endorses this project. The reviewer CLI and `GET /about` show the NVD notice.