# Audit rubric (draft)

Reviewers see a CVE id, CVSS, CWE ids and the description. They do not see the model's score, percentile, stratum or decision. Each item is a finding the model dismissed.

## Question

If a security team had seen only this information, should this finding have been escalated for a human to look at?

## Verdicts

- **escalate**: yes, it should have been. Typical signs: remote or unauthenticated code execution, command injection or authentication bypass in widely deployed network-facing software (VPNs, gateways, mail servers, management consoles, browsers); privilege escalation or memory corruption in an operating system or browser component; the description itself says the issue is exploited. A note is required: say which sign applies.
- **ok**: the dismissal was reasonable. Typical signs: needs local access and high privileges, needs user interaction with low impact, denial of service in a non-critical component, minor information disclosure, theoretical or heavily constrained.
- **unclear**: cannot tell from the text (for example a terse vendor title with no detail). Use rarely. A note is required: say what is missing.

## Rules

1. Decide from the displayed fields only. Do not look up KEV, EPSS or exploit databases. If you did look something up, say so in the note.
2. Review the queue in order. Skip only an item you cannot judge right now. It stays pending and comes back. Selective skipping biases the estimate.
3. A verdict cannot be changed once recorded.
4. The audit rate and the KEV-based rate are different quantities and are reported separately.

## Not yet covered

- A second reviewer on an overlap sample, so agreement can be reported (backlog).
- Calibration: after a pilot of about 20 items, rewrite the signs above from what was actually ambiguous.