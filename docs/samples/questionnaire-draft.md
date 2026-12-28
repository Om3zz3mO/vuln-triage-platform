# Questionnaire draft (not for sending until verified)

Evidence from commit `3000166a78fa386bc45fcc67a1127d385f895741`.

| Id | Question | Draft answer | Confidence | Limits | Verified by |
|---|---|---|---|---|---|
| Q1 | Are changes tested before release? | Yes. Tests and linting run on pull requests and are required to merge. | medium | A ruleset on main requires a pull request and passing checks. It was tested by hand and the generator does not verify it. | |
| Q2 | Do you scan for vulnerabilities? | Yes. Images are scanned in CI and an SBOM is produced. | medium | Only HIGH and CRITICAL findings with a fix block the build. Unfixed findings remain. | |
| Q3 | Do you scan for exposed secrets? | Yes. CI scans the checked-out files for secrets. | medium | The secret scan covers the checked-out files, not git history. | |
| Q4 | Is network access restricted? | Yes, by NetworkPolicy in the deployment chart. | medium | Tested on a throwaway kind cluster only. Image digest and pull-policy checks are skipped. The API has no authentication. | |
| Q5 | Do you enforce multi-factor authentication? | No evidence in this repository. A person must answer. | none |  | |
| Q6 | Is data encrypted at rest? | No evidence in this repository. A person must answer. | none |  | |
| Q7 | Have you had an external penetration test? | No evidence in this repository. A person must answer. | none |  | |
