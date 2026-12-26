# Data sources and provenance

## Data acquisition and storage

Raw third-party data is **never committed** to the repository (see `.gitignore`). Only the download and processing scripts under `ml/` are committed.

This product uses the NVD API but is not endorsed or certified by the NVD.
The reviewer CLI prints it when it starts, and triage-api serves it at `GET /about`.

Every successful download is recorded in `data/raw/_manifest.jsonl`, which is also excluded from version control. Each record contains:

| Field | Description |
|---|---|
| `source` | Data source identifier |
| `url` | Original download URL |
| `file` | Local file path relative to the repository root |
| `retrieved_at` | Retrieval timestamp in UTC (ISO 8601) |
| `bytes` | Downloaded file size in bytes |
| `sha256` | SHA-256 checksum |

Run `task data` to download all sources, then `task data:build` to create the labeled dataset. The build writes `data/processed/dataset.parquet` and `data/processed/dataset_meta.json`, and prints split-level feature coverage and CVSS distributions.

The NVD download was run twice during development, so the manifest may contain more than one NVD entry. The latest entry matches the data used. Rerunning the downloads does not guarantee byte-identical files because upstream datasets change. Exact reproduction requires the original files or files matching the recorded checksums.

## Data sources

| Source | URL | License / terms | Retrieved | Limits |
|---|---|---|---|---|
| NVD API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NIST states: "With the exception of material marked as copyrighted, information presented on NIST sites are considered public information and may be distributed or copied." NVD requests the attribution: "This product uses the NVD API but is not endorsed or certified by the NVD." Modified API content must not be attributed to NVD. API rate limits apply. | 2026-12-19 | 450,204 records. Many recent CVEs lack NVD-assigned CVSS, and enrichment can be delayed. Only CVSS v3.0, v3.1 and v4.0 are extracted. Records are current NVD data and may contain information added after the original publication date. |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Distributed under Creative Commons CC0 1.0 Universal. Do not imply CISA or DHS endorsement or misuse their logos. See the [official license](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). | 2026-12-19 | Catalog version `2026.12.18`, 1,861 entries, all matched to downloaded NVD records. Lists only vulnerabilities CISA identified as known exploited; it is not a complete list of exploited vulnerabilities. |
| EPSS (FIRST) | `https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz` | Free, no registration. Attribution to FIRST's EPSS project is requested in publications or products. | 2026-12-19 | Scores exist from 2021-04-14. Estimates population-level exploitation probability, not organization-specific risk. Monthly snapshots from 2023-12 to 2025-12. The `2024-12-01` file returned HTTP 403, so `2024-12-02` is used. |

## Labels and splits

A CVE is labeled positive if it is in the CISA KEV catalog by the applicable cutoff. Absence from KEV does not establish that a vulnerability was never exploited.

| Split | CVE publication date | KEV label cutoff |
|---|---|---|
| Train | Before 2024-01-01 | KEV additions before 2024-01-01 |
| Test | 2024-01-01 through 2025-06-30 | Catalog version `2026.12.18` |
| Excluded | After 2025-06-30, or missing date | Not evaluated |

Train labels use only what was known at the cutoff. Test labels use the full downloaded catalog, so the two splits have different observation windows. A CVE published on 2025-06-30 has about 536 days of observation before the catalog date. Later CVEs are excluded because they have had too little time to be added.

The builder records the KEV catalog version in `dataset_meta.json` but does not enforce one. Reproducing the exact test labels requires the original `kev.json`.

## Feature extraction

**CVSS.** Priority order: v3.1, then v3.0, then v4.0. Within a version, the `Primary` metric is preferred. The vector, score, version, source and type are stored, as is the record's `lastModified` timestamp. CVSS v2 is excluded, so CVEs scored only with v2 have no CVSS feature. The metric may come from NVD or from the CNA.

**CWE** identifiers come from NVD weakness descriptions, deduplicated.

**Products** come from NVD CPE configurations as vendor/product pairs, sorted alphabetically, keeping the first ten per CVE. CVEs affecting more than ten products have incomplete product information.

## Train/test distribution shift

- **CVSS coverage:** 67.2% of train CVEs have a CVSS score, versus 100% of test CVEs.
- **CVSS source:** among scored train CVEs, 94.8% use NVD's Primary metric. In test, about half (31,775 of 63,586) are Primary and half are Secondary (CNA-provided).
- **CVSS v4.0:** appears in 957 test CVEs and in none of the train CVEs.
- **Product coverage:** 99.9% in train versus 74.8% in test.

Models and baselines must handle these shifts explicitly.

### CVSS metric type by split

| Split | Primary | Secondary | Missing | Total |
|---|---:|---:|---:|---:|
| Train | 140,633 | 7,742 | 72,399 | 220,774 |
| Test | 31,775 | 31,811 | 8 | 63,594 |

### CVSS version by split

| Split | v3.0 | v3.1 | v4.0 | Missing | Total |
|---|---:|---:|---:|---:|---:|
| Train | 41,351 | 107,024 | 0 | 72,399 | 220,774 |
| Test | 943 | 61,686 | 957 | 8 | 63,594 |

## EPSS baseline

EPSS is used only as a comparison baseline, never as a model feature.

Each test CVE is matched with the first monthly snapshot on or after its publication date. If the CVE is not in that snapshot, the next two snapshots are tried. The measured lag between publication and snapshot is a median of 16 days and a maximum of 72 days. 513 test CVEs (none of them positives) have no EPSS score and are scored 0.

Snapshots taken after publication can contain information from after publication. In particular, 148 of the 282 test positives were already in KEV on or before the snapshot used for them. Evaluation reports EPSS both with all positives and excluding these, as described in `docs/baselines.md`.

The snapshots span two model versions: v3, and v4 from 2025-03-17. v5 (2026-06-15) is later than every snapshot used. Historical comparisons therefore span more than one model version.

## Dataset statistics

Generated by `task data:build` and recorded in `data/processed/dataset_meta.json`.

| Processing stage | CVE records |
|---|---:|
| NVD records processed | 450,204 |
| Rejected CVEs removed | 19,550 |
| Records after removing rejected | 430,654 |
| Excluded by publication date | 146,286 |
| In train and test splits | 284,368 |

Rejected CVEs are identified by NVD status `Rejected` or a description starting with `** REJECT`.

| Split | CVEs | Positives | Base rate (%) | CVSS (%) | CWE (%) | Products (%) |
|---|---:|---:|---:|---:|---:|---:|
| Train | 220,774 | 1,053 | 0.477 | 67.2 | 99.6 | 99.9 |
| Test | 63,594 | 282 | 0.443 | 100.0 | 99.7 | 74.8 |

## Evaluation limitations and temporal leakage

NVD features come from records downloaded in 2026, not from point-in-time historical records. The dataset is therefore a **retrospective temporal benchmark**, not a strict point-in-time evaluation. Possible sources of leakage:

- **CVSS** assigned or changed after publication.
- **CWE** classifications added or changed after publication.
- **Products:** CPE configurations updated after publication.
- **Descriptions** may contain exploitation language added after publication. This is checked before modeling.
- **Status** may reflect later changes.
- **EPSS** snapshots taken after publication, as described above.

A strict point-in-time evaluation would need historical NVD records or reliable feature-availability dates.

## Notes

- Preserve source attribution and license terms when redistributing or presenting results.
- Do not imply endorsement by NVD, CISA, DHS or FIRST, or misuse their logos.

## Official terms and documentation

- [NVD Terms of Use](https://nvd.nist.gov/developers/terms-of-use)
- [NVD API Documentation](https://nvd.nist.gov/developers/vulnerabilities)
- [NIST Copyrights and Disclaimers](https://www.nist.gov/copyrights-disclaimers)
- [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [CISA KEV License](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)
- [FIRST EPSS Data](https://www.first.org/epss/data.html)
- [FIRST EPSS FAQ](https://www.first.org/epss/faq.html)

## CISA Vulnrichment (comparison only)

[cisagov/vulnrichment](https://github.com/cisagov/vulnrichment), CC0. SSVC values are used only to compare results, never for training. Downloaded by `ml/compare_ssvc.py` and logged in the manifest; not committed.
