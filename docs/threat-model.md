# Threat model

Scope: triage-api, scorer, ingestor, reviewer, the model file and the CI pipeline. Written by the author, not independently reviewed.

## Assets

Triage decisions, audit verdicts, the model file, and the CI evidence report.

## Trust boundaries

External advisory and scan data into the ingestor; clients into triage-api; triage-api into the scorer; the model file into the scorer; contributors and third-party actions into CI.

## Threats

| # | Threat | Current mitigation | Remaining gap |
|---|---|---|---|
| 1 | Anyone who can reach the API submits findings or verdicts | NetworkPolicy; ingress exposes only /healthz and /about | No authentication. Any pod labelled as a client is trusted |
| 2 | Verdicts are forged | A verdict cannot be changed once recorded | Reviewer name is self-declared |
| 3 | A first submission with a misleading description fixes the decision for that CVE and target | Input validation | Later submissions return the stored decision |
| 4 | Advisory text is worded to lower the score | Missing CVSS is escalated | Text is otherwise trusted |
| 5 | A known-exploited CVE is dismissed | KEV and stated-exploitation override; re-check of dismissals | The Helm chart does not supply the KEV file yet |
| 6 | A replaced model file runs code (joblib is pickle) | Read-only mount; SHA-256 recorded at build | The hash is not verified at load |
| 7 | Scorer outage hides findings | Fails closed, counts errors, `ScorerFailing` alert rule | Alert rules have not run against a live Prometheus |
| 8 | Terminal escape sequences in descriptions | Reviewer strips control and format characters | None known |
| 9 | A compromised action or base image | Read-only workflow token; scans; SBOMs | Actions and images are not pinned by digest |
| 10 | A change bypasses checks | Ruleset requires a pull request and checks | A repository admin can edit the ruleset |

## Priority

Threat 5, then 1, then 6.