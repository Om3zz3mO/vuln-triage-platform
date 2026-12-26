# Audit rubric (draft 3, not yet tested)

Reviewers see a CVE id, CVSS, CWE ids and the description. They do not see the model's score, percentile, stratum or decision. Each item is a finding the model dismissed.

## Question

Given only this information, would you expect attackers to exploit this issue in the wild within about a year, so that a team with limited capacity should look at it before most other findings?

A real vulnerability that you would eventually fix is still "ok" if it would not be among the most urgent.

## Verdicts

- **escalate**: yes. A serious outcome (code execution, privilege escalation, authentication or authorization bypass, credential or data exposure) and a realistic attack path: remote with little or no prior access, or a local privilege escalation on a default or common configuration of widely installed software. A note is required: say which applies.
- **ok**: the dismissal was reasonable. Typical reasons: crash or denial of service only; a library function that is only dangerous if an application uses it in an unusual way; needs an unusual configuration, an administrator's action or a user running a crafted command; theoretical or heavily constrained.
- **unclear**: you cannot tell from the text. Use rarely. A note is required: say what is missing.

Judge the vulnerability, not your own environment. Not knowing whether a system uses the affected function is not "unclear". Use "unclear" only when the text does not say what the flaw allows.

## Rules

1. Decide from the displayed fields only. Do not look up KEV, EPSS or exploit databases.
2. Review the queue in order. Skip only an item you cannot judge right now.
3. A verdict cannot be changed once recorded.
4. If almost everything in a session is "escalate", say so in the session note. The population may simply be serious, or the wording may not discriminate.
5. The audit rate and the KEV-based rate are different quantities and are reported separately..

## Not yet covered

- A second reviewer on an overlap sample, so agreement can be reported (backlog).
- Calibration: after a pilot of about 20 items, rewrite the signs above from what was actually ambiguous.