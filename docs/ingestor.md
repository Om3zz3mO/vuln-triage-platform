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

The `traefik` command merges two sources by GHSA id, with the repository copy winning on duplicates:

1. The repository's published advisories (`/repos/traefik/traefik/security-advisories?state=published`), which works without authentication.
2. The reviewed global advisory database entries for the three Go module paths (`github.com/traefik/traefik`, `/v2`, `/v3`).

Reconciled by GHSA id on <date>: the repository listed 105 published advisories and the global database returned 79 for the three modules, 70 of them in both. Of the 35 advisories only in the repository, 33 had no CVE id or were withdrawn. The other 2 were missed by a global-only fetch: one is in the global database but with the package named just `Traefik` (so a module-path search cannot match it), and one was published in the repository but is absent from the global database. 9 advisories are only in the global database, so both sources are used.

Advisories without a CVE id are skipped and counted. Several describe dependency issues whose own CVEs are reported separately when an image is scanned. A newly published advisory can reach the global database weeks after the repository (27 days in one observed case) or not at all, which is why the repository is read directly. Newly published advisories appear after a CVE is assigned and the command is re-run.