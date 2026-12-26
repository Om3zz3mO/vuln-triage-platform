# Ingestor

`ingestor` turns external vulnerability data into findings and posts them to triage-api (`POST /findings`). It makes no triage decisions.

| Command | Input | Source value | Target |
|---|---|---|---|
| `trivy -file report.json` | Trivy JSON report (object with `Results`, or the older bare array) | `trivy` | each result's `Target` |
| `osv -file record.json -target NAME` | one OSV record, an array, or `{"vulns": [...]}` | `osv` | `-target` |
| `traefik` | GitHub global advisories API for the Traefik Go modules, or a saved response via `-file` | `advisory` | `traefik` |

## What gets skipped (and counted)

- Records without a CVE id (for example advisory-only ids). The model and triage-api need a CVE.
- Records without any description.
- Withdrawn records, and advisories for other packages.
- Duplicates of the same CVE and target within one input (kept once).

## Limits and caveats

- Input files larger than 256 MB are refused. Descriptions are cut at 20,000 bytes.
- OSV and some advisory records give a CVSS vector but no numeric score, so those findings are scored without the score token.
- Traefik advisories describe the product, not a deployed instance: they show the pipeline handling real advisory text, not that anything is vulnerable.
- Unauthenticated GitHub requests have a low rate limit. Set `GITHUB_TOKEN` to raise it. The token is sent only to the configured GitHub origin and is never printed.
- Retries are safe: triage-api returns the stored decision for a finding it has already seen.

## Traefik advisory coverage

The `traefik` command merges two sources by GHSA id. If an advisory is in both, the repository copy is kept.

1. The repository's published advisories (`/repos/traefik/traefik/security-advisories?state=published`).
2. Reviewed entries in the global advisory database for three Go module paths: `github.com/traefik/traefik`, `github.com/traefik/traefik/v2` and `github.com/traefik/traefik/v3`.

Both sources are needed. In the check below, a global-only fetch missed two advisories that have CVE ids, and the repository listing lacked nine that only the global database has.

Reconciled on 2026-12-20:

| | Records |
|---|---:|
| Repository, published | 105 |
| Global database only (not in the repository list) | 9 |
| **Unique records** | **114** |
| Kept (have a CVE id, not withdrawn, affect a Traefik module) | 70 |
| Skipped: no CVE id | 37 |
| Skipped: withdrawn | 5 |
| Skipped: affect other packages | 2 |

Observations behind the design:

- One advisory is in the global database but names its package just `Traefik`, so a module-path search cannot match it. It was published there 27 days after the repository copy.
- One advisory is published in the repository but the global API returned 404 for it (reviewed and unreviewed).
- Unreviewed global advisories for the three modules numbered 0 at the time, so excluding them loses nothing.

Advisories without a CVE id are skipped and counted. Some of them appear to describe dependency issues (a Go standard library or gRPC bug, for example) that would be reported under their own CVEs when an image is scanned, but this has not been checked advisory by advisory. Newly published advisories appear after a CVE is assigned and the command is re-run.

Unauthenticated GitHub requests have a low rate limit. A run makes about 6 to 8 requests. Set `GITHUB_TOKEN` to raise the limit.

## First real Trivy report

Checked on 2026-12-22 against the scorer image scan (Debian 13.8 base plus Python packages): 223 records, of which 104 kept, 104 repeats of the same CVE in the same target, and 15 skipped without a CVE id. All 15 were Debian `TEMP-*` placeholder ids (14 distinct) with severity LOW or UNKNOWN. 77 of the 104 kept findings (74%) carried a CVSS vector. A scan of the triage-api image reported no vulnerabilities (both the OS packages and the Go binary were analyzed).

## Attribution and licence

Advisory data comes from the [GitHub Advisory Database](https://github.com/github/advisory-database), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), and from the advisories published by the Traefik project. Advisory text is not committed to this repository.
