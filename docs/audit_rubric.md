# Audit rubric (draft)

Reviewers see a CVE id, CVSS, CWE ids and the description. They do not see the model's score, percentile, stratum or decision. Each item is a finding the model dismissed.
## Question

Given only this information, would you expect attackers to exploit this issue in the wild within about a year, so that a team with limited capacity should look at it before most other findings?

A real vulnerability that you would eventually fix is still "ok" if it would not be among the most urgent.

## Verdicts

- **escalate**: yes. It usually needs most of these: reachable remotely (or from a normal user position) with no or little prior access, a serious outcome (code execution, authentication or authorization bypass, identity spoofing, credential or data exposure), and it applies to default or common configurations of widely deployed software. A note is required: say which signs apply.
- **ok**: the dismissal was reasonable. Typical reasons: availability-only impact or impact limited to slowing a service, user or credential enumeration through timing, needs valid credentials or privileged access, needs an opt-in or unusual configuration, needs local access, theoretical or heavily constrained. A note is required when you hesitated.
- **unclear**: you cannot tell from the text. Use rarely. A note is required: say what is missing.

## Rules

1. Decide from the displayed fields only. Do not look up KEV, EPSS or exploit databases.
2. Review the queue in order. Skip only an item you cannot judge right now.
3. A verdict cannot be changed once recorded.
4. If almost everything in a session is "escalate", say so in the session note. The population may simply be serious, or the wording may not discriminate.
5. The audit rate and the KEV-based rate are different quantities and are reported separately..

## Not yet covered

- A second reviewer on an overlap sample, so agreement can be reported (backlog).
- Calibration: after a pilot of about 20 items, rewrite the signs above from what was actually ambiguous.