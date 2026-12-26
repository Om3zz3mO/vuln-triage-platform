# Audit pilot 2 (rubric draft 2)

Setup: the real Trivy report of the scorer image (104 findings; 27 escalated as no_cvss, 77 dismissed, none flagged by the model). Every dismissal was queued (AUDIT_PROBS = 1,1,1,1). One reviewer, first 25 queue items.

Result: 9 escalate, 9 ok, 7 unclear. None of the 104 CVEs was in the KEV catalog downloaded on 2026-12-19.

Not a miss-rate estimate: the sample is not random, covers few packages and has one reviewer.

What it showed: the rubric contradicted itself on local privilege escalation, and "unclear" was used for unknowns about the reviewer's own environment. Both are addressed in draft 3, which is not yet tested.

## Verdicts

Transcribed from the review session. The audit database itself was deleted.

| # | CVE | Verdict |
|---|---|---|
| 1 | CVE-2026-76642 | escalate |
| 2 | CVE-2011-3374 | ok |
| 3 | CVE-2026-78408 | escalate |
| 4 | CVE-2026-78409 | escalate |
| 5 | CVE-2026-78410 | escalate |
| 6 | CVE-2026-3184 | ok |
| 7 | CVE-2022-0563 | unclear |
| 8 | CVE-2017-18018 | ok |
| 9 | CVE-2025-5278 | ok |
| 10 | CVE-2026-56392 | escalate |
| 11 | CVE-2026-102473 | unclear |
| 12 | CVE-2026-102474 | ok |
| 13 | CVE-2026-56391 | ok |
| 14 | CVE-2026-53910 | ok |
| 15 | CVE-2026-91094 | escalate |
| 16 | CVE-2026-102010 | unclear |
| 17 | CVE-2026-114690 | unclear |
| 18 | CVE-2026-115455 | unclear |
| 19 | CVE-2026-114691 | unclear |
| 20 | CVE-2026-125709 | ok |
| 21 | CVE-2026-95619 | unclear |
| 22 | CVE-2026-115456 | ok |
| 23 | CVE-2026-54369 | escalate |
| 24 | CVE-2026-54371 | escalate |
| 25 | CVE-2026-54370 | escalate |

## How the verdicts were made

The reviewer searched the web for CVEs to judge how critical they were. This departs from the rubric rule to decide from the displayed fields only, so the review was not blind: a search can reveal whether a CVE is known to be exploited.
