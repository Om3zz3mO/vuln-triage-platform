# Comparison with CISA's SSVC assessments

An outside check that needs no judgement from the author. CISA publishes SSVC decision points for CVEs ([Vulnrichment](https://github.com/cisagov/vulnrichment), CC0). The table shows the share of each group that is flagged when the model and EPSS each flag the top 5% of test CVEs. CVSS >= 9 flags whatever it flags.

| CISA assessment | CVEs | Model flags | EPSS flags | CVSS >= 9 flags |
|---|---:|---:|---:|---:|
| All assessed, not in KEV | 62,114 | 4.8% | 4.9% | 13.0% |
| Proof of concept or active exploitation | 13,140 | 3.1% | 9.3% | 25.6% |
| Automatable with total impact | 4,314 | 18.2% | 16.2% | 82.8% |
| Both of the above | 1,480 | 13.6% | 22.2% | 85.3% |
| None of these (none, not automatable, partial) | 28,833 | 1.4% | 1.2% | 2.4% |

The model dismissed 3,531 CVEs that CISA rates automatable with total impact (81.8% of that group).

## Limits

- This is not the audit: these are test-set CVEs, not dismissed scan findings, and SSVC does not answer the rubric's question.
- Not fully independent: the model uses CVSS fields, which overlap with automatable and impact.
- Exploitation values can be updated after publication. They are not point-in-time.
- CVEs in KEV are excluded, because KEV is the training target.
- The data is CISA's assessment as downloaded; not every value is necessarily assigned by hand.
